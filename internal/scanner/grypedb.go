package scanner

import (
	"fmt"
	"sync"
	"time"

	"github.com/anchore/clio"
	"github.com/anchore/grype/grype"
	dbv6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/event"
	"github.com/anchore/grype/grype/event/parsers"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/wagoodman/go-partybus"
	"github.com/wagoodman/go-progress"

	"github.com/getupcloud/artifactor/internal/logx"
)

// DBOptions configures the preparation of the grype vulnerability database.
type DBOptions struct {
	Root       string // directory that holds the DB (DBRootDir)
	AppVersion string // version string sent in the User-Agent header
	CACert     string // path to a PEM CA certificate used to verify the DB server ("" = system roots)
	AutoUpdate bool   // download/update the DB when it is missing or outdated
	// URL is the base URL of the grype DB distribution (latest.json +
	// archive), e.g. an internal mirror for air-gapped clusters; empty =
	// the default anchore endpoint (--db-url / DB_URL).
	URL string
	// Force bypasses the update check throttle (the 2h last_update_check
	// TTL): used by manual updates requested from the UI.
	Force bool
	// DirectDownload fetches the listing (latest.json) and the DB archive
	// directly with net/http, instead of using the grype download library.
	// Insecure controls TLS verification for that download.
	DirectDownload bool
	Insecure       bool // skip TLS certificate verification for the direct DB download
}

// DBStatus describes the state of the grype vulnerability database.
type DBStatus struct {
	Dir           string     `json:"dir"`
	Built         *time.Time `json:"built,omitempty"`
	SchemaVersion string     `json:"schemaVersion,omitempty"`
	Error         string     `json:"error,omitempty"`
	// Updating is true while the database is being downloaded/updated in the
	// background (the SPA shows a status line while it lasts). It is managed
	// by the caller around NewProvider/RefreshDB, not by them.
	Updating bool `json:"updating,omitempty"`
}

// newCurator builds the grype DB curator for dbRoot, configured so that a
// stale database is preferred over no database and updates come from the
// default anchore distribution endpoint (or dbURL when set, e.g. an
// internal mirror). A non-empty caCert (path to a PEM file) is used to
// verify the download server instead of the system roots.
func newCurator(dbRoot, appVersion, caCert string, force bool, dbURL string) (dbv6.Curator, error) {
	installGrypeLogger() // show the DB download/update progress via logx

	cfg := installation.DefaultConfig(clio.Identification{Name: "artifactor", Version: appVersion})
	cfg.DBRootDir = dbRoot
	cfg.ValidateAge = false // a stale DB is better than no DB
	cfg.MaxAllowedBuiltAge = 90 * 24 * time.Hour
	if force {
		// manual update: no check frequency limit (0 = always allowed)
		cfg.UpdateCheckMaxFrequency = 0
	}

	clientCfg := distribution.DefaultConfig()
	clientCfg.ID = clio.Identification{Name: "artifactor", Version: appVersion}
	clientCfg.CACert = caCert
	if dbURL != "" {
		clientCfg.LatestURL = dbURL
	}
	client, err := distribution.NewClient(clientCfg)
	if err != nil {
		return nil, fmt.Errorf("create db client: %w", err)
	}
	return installation.NewCurator(cfg, client)
}

// NewProvider prepares the grype vulnerability database at opts.Root and
// returns a vulnerability provider backed by it. With AutoUpdate enabled the
// latest database is downloaded when missing or when an update check is due;
// an existing database is still used if the update fails (e.g. no network).
func NewProvider(opts DBOptions) (vulnerability.Provider, DBStatus, error) {
	status := DBStatus{Dir: opts.Root}

	curator, err := newCurator(opts.Root, opts.AppVersion, opts.CACert, opts.Force, opts.URL)
	if err != nil {
		return nil, status, fmt.Errorf("create db curator: %w", err)
	}

	if opts.AutoUpdate {
		var updateErr error
		if opts.DirectDownload {
			_, updateErr = directUpdate(opts)
		} else {
			_, updateErr = curatorUpdate(curator)
		}
		if updateErr != nil {
			status.Error = fmt.Sprintf("db update: %v", updateErr)
		}
	}

	reader, err := curator.Reader()
	if err != nil {
		if status.Error == "" {
			status.Error = err.Error()
		}
		return nil, status, fmt.Errorf("open vulnerability database (enable network or set --db-auto-update=false with an existing DB): %w", err)
	}
	if meta, err := reader.GetDBMetadata(); err == nil {
		status.Built = meta.BuildTimestamp
		status.SchemaVersion = fmt.Sprintf("%d.%d.%d", meta.Model, meta.Revision, meta.Addition)
	}

	return dbv6.NewVulnerabilityProvider(reader), status, nil
}

// RefreshDB checks for and applies a grype vulnerability DB update in place,
// returning a fresh provider backed by the (possibly updated) database. The
// provider is non-nil only when a usable DB is available afterwards; on
// failure callers should keep their previous provider.
func RefreshDB(opts DBOptions) (updated bool, provider vulnerability.Provider, status DBStatus, err error) {
	status = DBStatus{Dir: opts.Root}

	curator, err := newCurator(opts.Root, opts.AppVersion, opts.CACert, opts.Force, opts.URL)
	if err != nil {
		return false, nil, status, fmt.Errorf("create db curator: %w", err)
	}

	if opts.DirectDownload {
		updated, err = directUpdate(opts)
	} else {
		updated, err = curatorUpdate(curator)
	}
	if err != nil {
		status.Error = fmt.Sprintf("db update: %v", err)
		return updated, nil, status, err
	}

	reader, err := curator.Reader()
	if err != nil {
		if status.Error == "" {
			status.Error = err.Error()
		}
		return updated, nil, status, fmt.Errorf("open vulnerability database: %w", err)
	}
	if meta, err := reader.GetDBMetadata(); err == nil {
		status.Built = meta.BuildTimestamp
		status.SchemaVersion = fmt.Sprintf("%d.%d.%d", meta.Model, meta.Revision, meta.Addition)
	}

	return updated, dbv6.NewVulnerabilityProvider(reader), status, nil
}

// curatorUpdate runs curator.Update() with a stage watcher attached: the
// grype curator reports its update phases (including the hydration, which
// takes minutes on a fresh database and would otherwise be silent) on the
// event bus, not through its logger.
func curatorUpdate(curator dbv6.Curator) (bool, error) {
	stop := watchDBUpdate()
	defer stop()
	return curator.Update()
}

// watchDBUpdate subscribes to grype's vulnerability DB update event and
// logs the hydration phase as it happens. The returned stop function
// detaches the watcher (idempotent; the next update installs its own bus).
func watchDBUpdate() (stop func()) {
	bus := partybus.NewBus()
	sub := bus.Subscribe(event.UpdateVulnerabilityDatabase)
	grype.SetBus(bus)
	stopCh := make(chan struct{})
	go func() {
		defer sub.Unsubscribe()
		for {
			select {
			case <-stopCh:
				return
			case e := <-sub.Events():
				prog, err := parsers.ParseUpdateVulnerabilityDatabase(e)
				if err != nil {
					continue
				}
				logDBUpdateStages(prog, stopCh)
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(stopCh) }) }
}

// dbUpdateStagePollInterval is how often the DB update stage watcher polls
// the curator's stage. It is a var so tests can shrink it.
var dbUpdateStagePollInterval = time.Second

// logDBUpdateStages polls the stage of one DB update (the library stores it
// on an AtomicStage without a change channel) and logs the hydration phase:
// "hydrating vulnerability database ..." when it starts and the elapsed
// time once the stage moves on or the update completes.
func logDBUpdateStages(prog progress.StagedProgressable, stop <-chan struct{}) {
	var hydratingSince time.Time
	seen := map[string]bool{}
	ticker := time.NewTicker(dbUpdateStagePollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if stage := prog.Stage(); !seen[stage] {
				seen[stage] = true
				switch stage {
				case "hydrating":
					hydratingSince = time.Now()
					logx.Infof("hydrating vulnerability database ...")
				case "hashing":
					if !hydratingSince.IsZero() {
						logx.Infof("vulnerability DB hydrated in %s", time.Since(hydratingSince).Round(time.Second))
						hydratingSince = time.Time{}
					}
				}
			}
			if progress.IsCompleted(prog) {
				if !hydratingSince.IsZero() {
					logx.Infof("vulnerability DB hydrated in %s", time.Since(hydratingSince).Round(time.Second))
				}
				return
			}
		}
	}
}
