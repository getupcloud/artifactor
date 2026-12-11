// Command artifactor discovers every container image running in a
// Kubernetes cluster (via the kubernetes.default.svc endpoint when running
// in-cluster), scans each one with syft (SBOM) and grype (CVE matching) used
// as embedded Go libraries, honoring the imagePullSecrets attached to pods
// and service accounts, and presents the results in a single-page web app.
package main

import (
	"bytes"
	"context"
	_ "embed" // required for the go:embed directive below
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	flag "github.com/spf13/pflag" // flags defined and displayed with --

	"github.com/getupcloud/artifactor/internal/api"
	"github.com/getupcloud/artifactor/internal/azure"
	"github.com/getupcloud/artifactor/internal/clusters"
	"github.com/getupcloud/artifactor/internal/ecr"
	"github.com/getupcloud/artifactor/internal/gcp"
	"github.com/getupcloud/artifactor/internal/k8s"
	"github.com/getupcloud/artifactor/internal/logx"
	"github.com/getupcloud/artifactor/internal/metrics"
	"github.com/getupcloud/artifactor/internal/scanner"
	"github.com/getupcloud/artifactor/internal/selfupdate"
	"github.com/getupcloud/artifactor/internal/vex"
)

var version = "dev"

//go:embed web/index.html
var spaHTML []byte

//go:embed web/names.json
var namesJSON []byte

// spaWithVersion stamps the embedded SPA with the binary version so the
// browser can detect a backend upgrade and reload the new interface.
func spaWithVersion() []byte {
	return bytes.Replace(spaHTML, []byte("__ARTIFACTOR_VERSION__"), []byte(version), 1)
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "install", "uninstall":
			runInstallCmd(os.Args[1], os.Args[2:])
			return
		case "scan":
			runScanCmd(os.Args[2:])
			return
		case "cat":
			// internal helper used by `artifactor scan --in-cluster` to
			// download files from the scan pod (hidden from the usage output)
			runCatCmd(os.Args[2:])
			return
		case "--version", "-v":
			fmt.Printf("artifactor %s\n", version)
			return
		case "--help", "-h", "help":
			printMainUsage()
			return
		}
		if strings.HasPrefix(os.Args[1], "-") {
			// flags given without a subcommand: treat as `scan`
			// (backward compatibility with the previous default)
			runScanCmd(os.Args[1:])
			return
		}
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printMainUsage()
		os.Exit(2)
	}
	printMainUsage()
}

// printMainUsage prints the top-level subcommand help.
func printMainUsage() {
	fmt.Fprintf(os.Stderr, "Usage: artifactor [install|uninstall|scan] [flags]\n\n"+
		"Subcommands:\n"+
		"  scan         scan the cluster images and serve the web app\n"+
		"  install      deploy the manifests to the cluster via kubectl (--dump prints them instead)\n"+
		"  uninstall    remove the manifests from the cluster via kubectl (--dump prints them instead)\n\n"+
		"Run 'artifactor scan --help' for the scan flags.\n")
}

// runScanCmd implements the `scan` subcommand (the previous default
// behavior): scan the cluster and serve the SPA + API.
func runScanCmd(args []string) {
	fs := flag.NewFlagSet("artifactor scan", flag.ExitOnError)
	var (
		port               = fs.Int("port", envInt("PORT", 8080), "HTTP listen port")
		metricsListen      = fs.String("metrics-listen", envStr("METRICS_LISTEN", ""), "listen address of the Prometheus metrics endpoint (GET /metrics): [ip][:port], both optional (defaults 0.0.0.0:9090)")
		metricsCVEDetail   = fs.Bool("metrics-cve-detail", envBool("METRICS_CVE_DETAIL", true), "export the per-CVE series artifactor_image_cve and artifactor_image_cve_vex_suppressed in addition to the aggregated artifactor_image_vulnerabilities counts (disable to reduce cardinality; dashboards and alerts only need the counts)")
		accessLog          = fs.Bool("access-log", envBool("ACCESS_LOG", false), "log one line per HTTP request on the SPA/API and metrics servers (GET /healthz is skipped)")
		namespaceCSV       = fs.String("namespace", os.Getenv("NAMESPACE"), "only scan pods in these namespaces (comma-separated list; empty = all namespaces)")
		labelSelector      = fs.String("label-selector", os.Getenv("LABEL_SELECTOR"), "only scan pods matching this Kubernetes label selector (empty = all pods)")
		interval           = fs.Duration("scan-interval", envDuration("SCAN_INTERVAL", 0), "automatic rescan interval (0 disables)")
		scanOnStart        = fs.Bool("scan-on-start", envBool("SCAN_ON_START", false), "run one scan as soon as the grype vulnerability database is ready (the --scan-interval ticker still applies)")
		concurrency        = fs.Int("concurrency", envInt("CONCURRENCY", 3), "number of parallel image scans")
		dbDir              = fs.String("db-dir", envStr("DB_DIR", defaultDBDir()), "grype vulnerability database directory")
		dbUpdate           = fs.Bool("db-auto-update", envBool("DB_AUTO_UPDATE", true), "download/update the grype vulnerability DB on startup")
		dbURL              = fs.String("db-url", os.Getenv("DB_URL"), "base URL of the grype vulnerability DB distribution (latest.json + archive), e.g. an internal mirror for air-gapped clusters (empty = the default anchore endpoint)")
		dbCaCert           = fs.String("db-ca-cert", envStr("DB_CA_CERT", ""), "path to a PEM CA certificate used to verify the grype DB download server (instead of the system roots)")
		dbDirect           = fs.Bool("grype-db-direct-download", envBool("GRYPE_DB_DIRECT_DOWNLOAD", false), "download the grype vulnerability DB and its metadata directly over HTTP(S), without the grype download library (honors --insecure-skip-tls and --db-ca-cert)")
		ignoreDB           = fs.Bool("ignore-grype-db-unavailable", envBool("IGNORE_GRYPE_DB_UNAVAILABLE", false), "keep serving when the grype vulnerability DB is unavailable and cannot be downloaded (scans will fail until it is available; without this flag artifactor exits)")
		inCluster          = fs.Bool("in-cluster", envBool("IN_CLUSTER", false), "run the scan inside the cluster in a temporary pod with the same parameters (requires --export <dir>); the report is packed as a .tar.gz inside the pod, downloaded via the Kubernetes API and extracted locally")
		inClusterForce     = fs.Bool("in-cluster-force", envBool("IN_CLUSTER_FORCE", false), "with --in-cluster: overwrite existing scan resources and remove them afterwards without asking")
		inClusterKeep      = fs.Bool("in-cluster-keep", envBool("IN_CLUSTER_KEEP", false), "with --in-cluster: keep the created scan resources (pod and CA ConfigMap) after the run and print the kubectl command to remove them manually")
		inClusterImage     = fs.String("in-cluster-image", envStr("IN_CLUSTER_IMAGE", ""), "container image for the in-cluster scan pod (default: the image of the artifactor deployment manifest)")
		imagePullPolicy    = fs.String("image-pull-policy", envStr("IMAGE_PULL_POLICY", "IfNotPresent"), "imagePullPolicy of the in-cluster scan pod (Always, IfNotPresent or Never)")
		inClusterResources = fs.String("in-cluster-resources", envStr("IN_CLUSTER_RESOURCES", ""), "container resources of the in-cluster scan pod (comma-separated \"(requests|limits).(memory|cpu)=<quantity>\" entries overriding the defaults requests.cpu=100m,requests.memory=256Mi,limits.cpu=2,limits.memory=4Gi)")
		openshift          = fs.Bool("openshift", envBool("OPENSHIFT", false), "with --in-cluster: apply the OpenShift/OKD SecurityContextConstraints + RBAC manifests for the scan pod (requires cluster-admin)")
		exportTar          = fs.String("export-tar", "", "internal: create a .tar.gz of the export directory at this path (used by the in-cluster scan pod)")
		hold               = fs.Bool("hold", false, "internal: keep the container alive after the export completes (used by the in-cluster scan pod)")
		fromSBOM           = fs.String("from-sbom", envStr("FROM_SBOM", ""), "scan an SBOM file or all files of a directory (non-recursive) with grype only, skipping syft and image download")
		vexPaths           = fs.StringArray("vex", nil, "path to a VEX document (OpenVEX or CSAF) or a directory of VEX documents (non-recursive); repeatable, all documents are combined")
		dbRefresh          = fs.Duration("db-refresh-interval", envDuration("DB_REFRESH_INTERVAL", 24*time.Hour), "check for grype DB updates on this interval while running (0 disables)")
		historyDir         = fs.String("history-dir", envStr("HISTORY_DIR", ""), "save a snapshot of every successful scan under this directory (day/time of the scan start; empty disables)")
		stateDir           = fs.String("state-dir", os.Getenv("STATE_DIR"), "save the scan results (state.json) in this directory after each successful scan and restore them at startup, so a restart serves the last results without a scan (empty disables)")
		leaderElection     = fs.Bool("leader-election", envBool("LEADER_ELECTION", false), "elect a single scan leader among replicas via a Kubernetes Lease (installed deployments): only the leader runs scans; the other replicas serve the restored state and reject scan triggers")
		platform           = fs.String("platform", envStr("PLATFORM", "linux/"+runtime.GOARCH), "image platform to scan (e.g. linux/amd64)")
		scanTimeout        = fs.Duration("scan-timeout", envDuration("SCAN_TIMEOUT", 15*time.Minute), "per-image scan timeout")
		exportHTML         = fs.String("export-html", envStr("EXPORT_HTML", ""), "run a scan, export the report as a single self-contained HTML file to this path, and exit")
		exportSBOM         = fs.String("export-sbom", envStr("EXPORT_SBOM", ""), "run a scan, export one syft SBOM (syft-json) per image into this directory, and exit")
		exportGrype        = fs.String("export-grype", envStr("EXPORT_GRYPE", ""), "run a scan, export one grype JSON report per image into this directory, and exit")
		exportAll          = fs.String("export", envStr("EXPORT", ""), "run a scan, export the full report (scan.html + sbom/ + grype/) into this directory, and exit")
		exportCSV          = fs.String("export-csv", envStr("EXPORT_CSV", ""), "run a scan, export the CVE report as CSV to this file, and exit")
		openReport         = fs.String("open", envStr("OPEN", ""), "open the exported scan.html with this command after --export (default \"xdg-open\"; ${FILE} is replaced by the path)")
		ecrAuth            = fs.Bool("ecr-auth", envBool("ECR_AUTH", true), "authenticate to AWS ECR registries via the AWS credential chain (IRSA) when no pull secret matches")
		gcpAuth            = fs.Bool("gcp-auth", envBool("GCP_AUTH", true), "authenticate to Google registries (gcr.io/Artifact Registry) via GKE Workload Identity when no pull secret matches")
		azureAuth          = fs.Bool("azure-auth", envBool("AZURE_AUTH", true), "authenticate to Azure Container Registry via Microsoft Entra Workload ID when no pull secret matches")
		keepSBOM           = fs.Bool("keep-sbom", envBool("KEEP_SBOM", true), "keep the syft SBOM of each image in memory (needed by --export-sbom; disable to save memory)")
		goMainPseudo       = fs.Bool("go-main-module-pseudo-versions", envBool("GO_MAIN_MODULE_PSEUDO_VERSIONS", false), "match the Go main module against advisories even when its version is a pseudo-version (v0.0.0-...): finds CVEs otherwise silently skipped, at the cost of false positives (VEX can suppress them)")
		goSymbols          = fs.Bool("go-symbols", envBool("GO_SYMBOLS", true), "capture function symbols from Go binaries (pclntab) so grype matches at function granularity: fewer false positives on Go modules; disable to save scan time and memory")
		insecure           = fs.Bool("insecure-skip-tls", envBool("INSECURE_SKIP_TLS", false), "skip TLS certificate verification for remote servers (image registries, the vulnerability-name refresh and direct grype DB downloads)")
		customerName       = fs.String("customer-name", os.Getenv("CUSTOMER_NAME"), "customer name shown in the execution logs and report title")
		clusterName        = fs.String("cluster-name", os.Getenv("CLUSTER_NAME"), "cluster name shown in the execution logs and report title")
		logLevel           = fs.String("log-level", envStr("LOG_LEVEL", "info"), "log verbosity: debug, info, warn or err")
		noCheckUpdate      = fs.Bool("no-check-update-version", envBool("NO_CHECK_UPDATE_VERSION", false), "skip the startup check for a newer artifactor release on GitHub")
		noOpenBrowser      = fs.Bool("no-open-browser", envBool("NO_OPEN_BROWSER", false), "do not open the web UI in the default browser when the local server starts")
		showVersion        = fs.Bool("version", false, "print version and exit")
	)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: artifactor scan [flags]\n\nFlags:\n")
		fs.PrintDefaults()
	}
	fs.Lookup("open").NoOptDefVal = "xdg-open"
	fs.Lookup("export-tar").Hidden = true
	fs.Lookup("hold").Hidden = true
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	setLogPrefix(*customerName, *clusterName)
	log.SetFlags(log.LstdFlags)

	lvl, err := logx.Parse(*logLevel)
	if err != nil {
		fatalf("--log-level: %v", err)
	}
	logx.Set(lvl)

	if *showVersion {
		fmt.Printf("artifactor %s\n", version)
		return
	}

	if _, err := parseImagePullPolicy(*imagePullPolicy); err != nil {
		fatalf("--image-pull-policy: %v", err)
	}

	metricsAddr, err := metrics.ParseListen(*metricsListen)
	if err != nil {
		fatalf("--metrics-listen: %v", err)
	}

	// VEX documents: repeatable --vex flag plus the comma-separated VEX env.
	if env := os.Getenv("VEX"); env != "" {
		*vexPaths = append(*vexPaths, splitNamespaces(env)...)
	}
	vexFiles, err := scanner.ResolveVexFiles(*vexPaths)
	if err != nil {
		fatalf("--vex: %v", err)
	}
	vexDocs := make([]scanner.VexDoc, len(vexFiles))
	for i, f := range vexFiles {
		vexDocs[i] = scanner.VexDoc{Path: f, Name: filepath.Base(f)}
		logx.Infof("vex document loaded: %s", f)
	}

	resources, err := parsePodResources(*inClusterResources)
	if err != nil {
		fatalf("--in-cluster-resources: %v", err)
	}

	namespaces := splitNamespaces(*namespaceCSV)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	checkForUpdate(ctx, *noCheckUpdate, *hold, *insecure)

	if *inCluster || *inClusterForce {
		err := runInClusterScan(ctx, inClusterOpts{
			Force:           *inClusterForce,
			Keep:            *inClusterKeep,
			Image:           *inClusterImage,
			ImagePullPolicy: *imagePullPolicy,
			Resources:       resources,
			Namespaces:      namespaces,
			LabelSelector:   *labelSelector,
			Concurrency:     *concurrency,
			DBAutoUpdate:    *dbUpdate,
			DBCACert:        *dbCaCert,
			DBURL:           *dbURL,
			DBDirect:        *dbDirect,
			IgnoreDB:        *ignoreDB,
			Platform:        *platform,
			ScanTimeout:     *scanTimeout,
			ECRAuth:         *ecrAuth,
			GCPAuth:         *gcpAuth,
			AzureAuth:       *azureAuth,
			KeepSBOM:        *keepSBOM,
			Insecure:        *insecure,
			GoMainPseudo:    *goMainPseudo,
			GoSymbols:       *goSymbols,
			CustomerName:    *customerName,
			ClusterName:     *clusterName,
			LogLevel:        *logLevel,
			FromSBOM:        *fromSBOM,
			VexFiles:        vexFiles,
			ExportHTML:      *exportHTML,
			ExportSBOM:      *exportSBOM,
			ExportGrype:     *exportGrype,
			ExportAll:       *exportAll,
			ExportCSV:       *exportCSV,
			OpenCmd:         *openReport,
			OpenShift:       *openshift,
		})
		if err != nil {
			fatalf("in-cluster scan: %v", err)
		}
		return
	}

	if *exportHTML != "" || *exportSBOM != "" || *exportGrype != "" || *exportAll != "" || *exportCSV != "" {
		err := runExport(ctx, exportRequest{
			htmlPath: *exportHTML,
			sbomDir:  *exportSBOM,
			grypeDir: *exportGrype,
			allDir:   *exportAll,
			csvPath:  *exportCSV,
			tarPath:  *exportTar,
		}, *dbDir, *dbUpdate, *dbCaCert, *dbURL, *dbDirect, *ignoreDB, *fromSBOM, vexDocs, namespaces, *labelSelector, *platform, *scanTimeout, *concurrency, *ecrAuth, *gcpAuth, *azureAuth, *keepSBOM, *insecure, *goMainPseudo, *goSymbols, *customerName, *clusterName, *openReport)
		if err != nil {
			fatalf("export: %v", err)
		}
		if *hold {
			// keep the container running so the in-cluster CLI can download
			// the report via exec; pod deletion sends SIGTERM
			logx.Infof("export done; holding until the report is downloaded (SIGTERM to exit)")
			<-ctx.Done()
		}
		return
	}

	// 1. Kubernetes client: in-cluster (kubernetes.default.svc) or kubeconfig.
	//    With --from-sbom no cluster access is needed: syft and the image
	//    download are skipped, only the local SBOM file(s) are scanned.
	//    The startup cluster becomes the initial entry of the cluster
	//    registry the SPA manages (further clusters can be added by pasting
	//    kubeconfigs in the UI).
	var k8sClient *k8s.Client
	mode, k8sErr := "from-sbom", error(nil)
	mgr := clusters.New()
	if *fromSBOM == "" {
		k8sClient, mode, k8sErr = k8s.New()
		if k8sErr != nil {
			logx.Warnf("%v (the web UI will show this error)", k8sErr)
		} else {
			logx.Infof("kubernetes client ready (mode: %s)", mode)
		}
		startupName := *clusterName
		if startupName == "" {
			if mode == "in-cluster" {
				startupName = "in-cluster"
			} else {
				startupName = "default"
			}
		}
		var kubeconfigData []byte
		if mode == "kubeconfig" {
			if data, err := os.ReadFile(k8s.DefaultKubeconfigPath()); err == nil {
				kubeconfigData = data
			}
		}
		if err := mgr.AddStartup(startupName, mode, k8sClient, kubeconfigData, k8sErr); err != nil {
			logx.Warnf("cluster registry: %v", err)
		}
	} else {
		logx.Infof("SBOM input mode: %s (kubernetes client skipped)", *fromSBOM)
	}

	// 1b. Leader election (only on installed deployments: the chart/install
	//     send LEADER_ELECTION=true and the pod runs in-cluster). Only the
	//     leader runs scans; the other replicas serve the restored state.
	var isLeader atomic.Bool
	leaderCh := make(chan struct{})
	var becomeLeader sync.Once
	markLeader := func() {
		becomeLeader.Do(func() {
			isLeader.Store(true)
			close(leaderCh)
		})
	}
	leaderElectionOn := *leaderElection && mode == "in-cluster" && k8sClient != nil
	if leaderElectionOn {
		namespace, identity := podNamespace(), podIdentity()
		logx.Infof("leader election enabled (lease %s/%s, identity %s)", namespace, k8s.LeaderLeaseName, identity)
		go func() {
			if err := k8sClient.RunLeaderElection(ctx, namespace, identity, func() {
				logx.Infof("became the scan leader")
				markLeader()
			}, func() {
				logx.Warnf("lost the scan leadership (replicas?): scans are paused until re-elected")
				isLeader.Store(false)
			}); err != nil {
				logx.Warnf("leader election unavailable: %v (running as the only leader)", err)
				markLeader()
			}
		}()
	} else {
		markLeader()
	}
	// nil = always the leader (no leader election configured)
	var amLeader func() bool
	if leaderElectionOn {
		amLeader = func() bool { return isLeader.Load() }
	}

	// 2. Scanner + result store + HTTP API (served immediately; the
	//    vulnerability DB initializes in the background below).
	store := scanner.NewStore()
	var ecrProvider *ecr.Provider
	if *ecrAuth {
		ecrProvider = ecr.NewProvider()
	}
	var gcpProvider *gcp.Provider
	if *gcpAuth {
		gcpProvider = gcp.NewProvider()
	}
	var azureProvider *azure.Provider
	if *azureAuth {
		azureProvider = azure.NewProvider()
	}
	var sc *scanner.Scanner
	if *fromSBOM != "" || k8sErr == nil {
		sc = scanner.New(scanner.Options{
			Namespaces:                 namespaces,
			LabelSelector:              *labelSelector,
			FromSBOM:                   *fromSBOM,
			ECR:                        ecrProvider,
			GCP:                        gcpProvider,
			Azure:                      azureProvider,
			KeepSBOM:                   *keepSBOM,
			Insecure:                   *insecure,
			Platform:                   *platform,
			Timeout:                    *scanTimeout,
			Concurrency:                *concurrency,
			Store:                      store,
			GoMainModulePseudoVersions: *goMainPseudo,
			GoSymbols:                  *goSymbols,
			VexDocs:                    vexDocs,
			StateDir:                   *stateDir,
		})
	}

	// 2b. Restore the saved scan results (--state-dir), so the UI, the API
	//     and /metrics show the last known results immediately after a
	//     restart — marked as "restored" until the next live scan.
	vexMgr := vex.New()
	var restoredAt *time.Time
	if *stateDir != "" {
		loaded, err := store.LoadState(*stateDir)
		switch {
		case err == nil:
			at := loaded.SavedAt
			restoredAt = &at
			logx.Infof("restored scan results from %s (saved %s)",
				filepath.Join(*stateDir, scanner.StateFileName), at.Format(time.RFC3339))
			for _, d := range loaded.Vex {
				if _, err := vexMgr.Add(d.Name, []byte(d.Content)); err != nil {
					logx.Warnf("cannot restore VEX document %s: %v", d.Name, err)
				}
			}
		case errors.Is(err, os.ErrNotExist):
			logx.Debugf("no saved scan state in %s (first run)", *stateDir)
		default:
			logx.Warnf("saved scan state ignored: %v", err)
		}
	}
	if sc != nil && len(vexMgr.List()) > 0 {
		// make the restored uploads effective for future scans (the
		// restored results already carry their VEX statuses)
		sc.SetVexDocs(append(append([]scanner.VexDoc(nil), vexDocs...), vexMgr.Docs()...))
	}

	var dbMu sync.RWMutex
	dbStatus := scanner.DBStatus{Dir: *dbDir, Updating: true} // cleared when the background init finishes

	// doDBRefresh runs one DB update check and swaps the provider in place.
	// The caller must have set dbStatus.Updating under dbMu; on failure the
	// current (still usable) DB is kept and Updating is cleared.
	doDBRefresh := func(force bool) {
		logx.Debugf("checking for vulnerability DB update ...")
		updated, provider, status, err := scanner.RefreshDB(scanner.DBOptions{
			Root:           *dbDir,
			AppVersion:     version,
			CACert:         *dbCaCert,
			URL:            *dbURL,
			DirectDownload: *dbDirect,
			Insecure:       *insecure,
			Force:          force,
		})
		dbMu.Lock()
		if err != nil {
			// keep the current (still usable) DB; just log the failure
			dbStatus.Updating = false
			dbMu.Unlock()
			store.IncDBUpdateFailures()
			logx.Warnf("vulnerability DB refresh failed: %v", err)
			return
		}
		dbStatus = status
		dbMu.Unlock()
		if status.Built != nil {
			store.SetGrypeDBBuilt(status.Built)
		}
		if sc != nil && provider != nil {
			sc.SetProvider(provider)
		}
		if updated {
			logx.Infof("vulnerability DB updated (schema %s)", status.SchemaVersion)
		} else if force {
			logx.Infof("vulnerability DB already up to date (manual check)")
		} else {
			logx.Debugf("vulnerability DB already up to date")
		}
	}

	// refreshNow is the API trigger for manual DB updates (bypasses the 2h
	// throttle); it runs in the background so the request returns promptly.
	refreshNow := func() error {
		dbMu.Lock()
		defer dbMu.Unlock()
		if dbStatus.Updating {
			return fmt.Errorf("vulnerability DB update already in progress")
		}
		dbStatus.Updating = true
		logx.Infof("manual vulnerability DB update requested from the SPA")
		go doDBRefresh(true)
		return nil
	}

	server := api.New(api.Options{
		Store:        store,
		Scanner:      sc,
		SPA:          spaWithVersion(),
		NamesJSON:    namesJSON,
		Clusters:     mgr,
		Namespaces:   namespaces,
		Mode:         mode,
		K8sErr:       k8sErr,
		Insecure:     *insecure,
		CustomerName: *customerName,
		ClusterName:  *clusterName,
		Version:      version,
		DB: func() scanner.DBStatus {
			dbMu.RLock()
			defer dbMu.RUnlock()
			return dbStatus
		},
		RefreshDB:  refreshNow,
		HistoryDir: *historyDir,
		AccessLog:  *accessLog,
		VexDocs:    vexDocs,
		Vex:        vexMgr,
		Restored:   restoredAt,
		AmLeader:   amLeader,
	})

	httpServer := &http.Server{
		Addr:              ":" + strconv.Itoa(*port),
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		logx.Infof("listening on http://0.0.0.0:%d (access with: kubectl port-forward ...)", *port)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fatalf("http server: %v", err)
		}
	}()

	// Prometheus metrics on a dedicated listen address (--metrics-listen,
	// defaults 0.0.0.0:9090). A bind failure must not take the SPA down:
	// warn and continue without metrics.
	var metricsHandler http.Handler = metrics.New(store, *metricsCVEDetail, version)
	if *accessLog {
		metricsHandler = api.AccessLog(metricsHandler)
	}
	metricsServer := &http.Server{
		Addr:              metricsAddr,
		Handler:           metricsHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		logx.Infof("metrics listening on http://%s/metrics", metricsAddr)
		if err := metricsServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logx.Warnf("metrics server: %v (Prometheus metrics will be unavailable)", err)
		}
	}()

	maybeOpenBrowser(*port, *noOpenBrowser)

	// Refresh the named vulnerabilities list from the GitHub repository at
	// startup (10s timeout); the embedded copy stays as fallback.
	go func() {
		if err := server.FetchNamedVulns(ctx); err != nil {
			logx.Warnf("cannot refresh named vulnerabilities from GitHub: %v (using the embedded copy)", err)
		} else {
			logx.Infof("named vulnerabilities refreshed from GitHub")
		}
	}()

	// 3. Grype vulnerability database: downloads on first run (can take a
	//    while), so it runs in the background while the UI is already up.
	dbDone := make(chan struct{})
	go func() {
		defer close(dbDone)
		logx.Infof("preparing grype vulnerability database at %s (first run downloads the DB) ...", *dbDir)
		provider, status, dbErr := scanner.NewProvider(scanner.DBOptions{
			Root:           *dbDir,
			AppVersion:     version,
			CACert:         *dbCaCert,
			URL:            *dbURL,
			AutoUpdate:     *dbUpdate,
			DirectDownload: *dbDirect,
			Insecure:       *insecure,
		})
		dbMu.Lock()
		dbStatus = status
		dbMu.Unlock()
		if dbErr != nil {
			if status.Error != "" {
				store.IncDBUpdateFailures()
			}
			if *ignoreDB {
				logx.Warnf("vulnerability database: %v (scans will fail until it is available)", dbErr)
				if status.Error != "" {
					store.SetDBError(status.Error)
				}
				return
			}
			msg := fmt.Sprintf("vulnerability database unavailable: %v", dbErr)
			if status.Error != "" {
				msg = fmt.Sprintf("vulnerability database unavailable: %v (update: %s)", dbErr, status.Error)
			}
			fatalf("%s", msg)
		}
		built := ""
		if status.Built != nil {
			built = ", built " + status.Built.Format(time.RFC3339)
			store.SetGrypeDBBuilt(status.Built)
		}
		logx.Infof("vulnerability database ready (schema %s%s)", status.SchemaVersion, built)
		if sc != nil {
			sc.SetProvider(provider)
		}
	}()

	// 3b. Periodic DB refresh: while the server runs, re-check for a newer
	//     grype DB on --db-refresh-interval and swap the provider in place.
	go func() {
		<-dbDone // never touch the DB dir while the initial download runs
		if *dbRefresh <= 0 {
			return
		}
		t := time.NewTicker(*dbRefresh)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				dbMu.Lock()
				if dbStatus.Updating {
					// a manual update is already in progress
					dbMu.Unlock()
					continue
				}
				dbStatus.Updating = true
				dbMu.Unlock()
				doDBRefresh(false)
			}
		}
	}()

	// 4. Scan loop: scans start on demand (the "Scan now" button posts to
	//    /api/scan), at startup with --scan-on-start, or via an explicitly
	//    configured --scan-interval. Each run targets the cluster currently
	//    selected in the registry.
	runScan := func() {
		if sc == nil {
			return
		}
		if !isLeader.Load() {
			logx.Debugf("not the scan leader: skipping scan trigger")
			return
		}
		var client *k8s.Client
		if *fromSBOM == "" {
			var err error
			client, err = mgr.SelectedClient()
			if err != nil {
				logx.Warnf("scan skipped: %v", err)
				return
			}
		}
		scanCtx, cancel := context.WithCancel(ctx)
		if !store.TryStartScan(cancel) {
			cancel()
			logx.Infof("scan already running, skipping trigger")
			return
		}
		go func() {
			defer cancel()
			err := sc.RunOnce(scanCtx, client, mgr.ScanNamespaces(namespaces))
			store.FinishScan(scanner.ScanResult(err))
			if err != nil && err != context.Canceled {
				logx.Errorf("scan run failed: %v", err)
				store.SetDBError(err.Error())
			} else if err == nil {
				server.SaveHistory()
			}
		}()
	}
	var ticker *time.Ticker
	var tickerCh <-chan time.Time
	if *interval > 0 {
		ticker = time.NewTicker(*interval)
		tickerCh = ticker.C
		defer ticker.Stop()
	}

	// 4b. --scan-on-start: run one scan as soon as the vulnerability DB
	//     initialization finishes. Waiting for dbDone guarantees the scan
	//     never starts without a DB; when the DB is unavailable the trigger
	//     is skipped with a warning instead of recording a scan error.
	if *scanOnStart {
		go func() {
			logx.Infof("startup scan enabled (--scan-on-start): waiting for the vulnerability database")
			<-dbDone
			<-leaderCh // with leader election, only the leader triggers it
			run, warning := startupScanDecision(sc != nil, sc != nil && sc.Provider() != nil)
			if !run {
				if warning != "" {
					logx.Warnf("%s", warning)
				}
				return
			}
			logx.Infof("starting the startup scan (--scan-on-start)")
			runScan()
		}()
	}

	for {
		select {
		case <-ctx.Done():
			logx.Infof("shutting down ...")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = httpServer.Shutdown(shutdownCtx)
			_ = metricsServer.Shutdown(shutdownCtx)
			cancel()
			return
		case <-tickerCh:
			logx.Infof("rescan interval (%s) elapsed", *interval)
			runScan()
		}
	}
}

// startupScanDecision reports whether the --scan-on-start trigger can run once
// the vulnerability DB initialization has finished. Without a scanner (no
// Kubernetes client and no SBOM input) or a vulnerability provider (DB
// unavailable) the scan must be skipped; the returned warning is logged.
func startupScanDecision(hasScanner, hasProvider bool) (bool, string) {
	if !hasScanner {
		return false, "startup scan skipped: no Kubernetes client available"
	}
	if !hasProvider {
		return false, "startup scan skipped: vulnerability database unavailable"
	}
	return true, ""
}

// exportRequest holds the destinations of the --export* one-shot flags.
type exportRequest struct {
	htmlPath string // --export-html: single self-contained HTML file
	sbomDir  string // --export-sbom: directory for per-image syft SBOMs
	grypeDir string // --export-grype: directory for per-image grype JSON reports
	allDir   string // --export: directory with scan.html + sbom/ + grype/
	csvPath  string // --export-csv: CVE report as CSV
	tarPath  string // --export-tar: .tar.gz of the export directory (internal)
}

// runCatCmd is an internal helper used by `artifactor scan --in-cluster` to
// download files from the scan pod: it prints the given file to stdout.
func runCatCmd(args []string) {
	if len(args) != 1 {
		fatalf("usage: artifactor cat <file>")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fatalf("cat: %v", err)
	}
	if _, err := os.Stdout.Write(data); err != nil {
		fatalf("cat: %v", err)
	}
}

// runExport implements the --export* flags: prepare the DB, scan every image
// once, write the requested artifacts, and exit.
func runExport(ctx context.Context, req exportRequest, dbDir string, dbUpdate bool, dbCaCert string, dbURL string, dbDirect, ignoreDB bool, fromSBOM string, vexDocs []scanner.VexDoc, namespaces []string, labelSelector string, platform string, scanTimeout time.Duration, concurrency int, ecrAuth, gcpAuth, azureAuth, keepSBOM, insecure, goMainPseudo, goSymbols bool, customerName, clusterName, openCmd string) error {
	if req.tarPath != "" && req.allDir == "" {
		return fmt.Errorf("--export-tar requires --export <dir>")
	}

	var k8sClient *k8s.Client
	mode := "from-sbom"
	if fromSBOM == "" {
		var k8sErr error
		k8sClient, mode, k8sErr = k8s.New()
		if k8sErr != nil {
			return fmt.Errorf("no cluster access: %w", k8sErr)
		}
		logx.Infof("kubernetes client ready (mode: %s)", mode)
	} else {
		logx.Infof("SBOM input mode: %s (kubernetes client skipped)", fromSBOM)
	}

	logx.Infof("preparing grype vulnerability database at %s ...", dbDir)
	provider, dbStatus, dbErr := scanner.NewProvider(scanner.DBOptions{
		Root:           dbDir,
		AppVersion:     version,
		CACert:         dbCaCert,
		URL:            dbURL,
		AutoUpdate:     dbUpdate,
		DirectDownload: dbDirect,
		Insecure:       insecure,
	})
	if dbErr != nil {
		if !ignoreDB {
			if dbStatus.Error != "" {
				return fmt.Errorf("vulnerability database unavailable: %v (update: %s)", dbErr, dbStatus.Error)
			}
			return fmt.Errorf("vulnerability database unavailable: %v", dbErr)
		}
		logx.Warnf("vulnerability database: %v (images will be scanned but CVE matching will fail)", dbErr)
	}

	store := scanner.NewStore()
	if dbStatus.Error != "" {
		store.SetDBError(dbStatus.Error)
	}
	var ecrProvider *ecr.Provider
	if ecrAuth {
		ecrProvider = ecr.NewProvider()
	}
	var gcpProvider *gcp.Provider
	if gcpAuth {
		gcpProvider = gcp.NewProvider()
	}
	var azureProvider *azure.Provider
	if azureAuth {
		azureProvider = azure.NewProvider()
	}
	// SBOM exports need the SBOM retained in memory; force it on when the
	// user asked for sbom/complete exports.
	if (req.sbomDir != "" || req.allDir != "") && !keepSBOM {
		logx.Warnf("--keep-sbom=false but an SBOM export was requested; forcing SBOM retention for this run")
		keepSBOM = true
	}
	sc := scanner.New(scanner.Options{
		Namespaces:                 namespaces,
		LabelSelector:              labelSelector,
		FromSBOM:                   fromSBOM,
		Provider:                   provider,
		ECR:                        ecrProvider,
		GCP:                        gcpProvider,
		Azure:                      azureProvider,
		KeepSBOM:                   keepSBOM,
		Insecure:                   insecure,
		Platform:                   platform,
		Timeout:                    scanTimeout,
		Concurrency:                concurrency,
		Store:                      store,
		GoMainModulePseudoVersions: goMainPseudo,
		GoSymbols:                  goSymbols,
		VexDocs:                    vexDocs,
	})

	if fromSBOM != "" {
		logx.Infof("scanning SBOM file(s) with grype ...")
	} else {
		logx.Infof("scanning all cluster images ...")
	}
	if err := sc.RunOnce(ctx, k8sClient, nil); err != nil && err != context.Canceled {
		return err
	}

	server := api.New(api.Options{
		Store:        store,
		SPA:          spaWithVersion(),
		NamesJSON:    namesJSON,
		Mode:         mode,
		Insecure:     insecure,
		CustomerName: customerName,
		ClusterName:  clusterName,
		Version:      version,
		DB:           func() scanner.DBStatus { return dbStatus },
	})

	// refresh the named vulnerabilities list (10s timeout); the embedded
	// copy is used when the fetch fails
	if err := server.FetchNamedVulns(ctx); err != nil {
		logx.Warnf("cannot refresh named vulnerabilities from GitHub: %v (using the embedded copy)", err)
	}

	if req.htmlPath != "" {
		if err := os.WriteFile(req.htmlPath, server.ExportHTML(), 0o644); err != nil {
			return err
		}
		logx.Infof("HTML report exported to %s", req.htmlPath)
	}
	if req.sbomDir != "" {
		n, err := server.ExportSBOMs(req.sbomDir)
		if err != nil {
			return err
		}
		logx.Infof("%d SBOM(s) exported to %s", n, req.sbomDir)
	}
	if req.grypeDir != "" {
		n, err := server.ExportGrype(req.grypeDir)
		if err != nil {
			return err
		}
		logx.Infof("%d grype report(s) exported to %s", n, req.grypeDir)
	}
	if req.allDir != "" {
		htmlPath, csvPath, sbomCount, grypeCount, err := server.ExportAll(req.allDir)
		if err != nil {
			return err
		}
		logx.Infof("full report exported to %s (%s, %s, %d SBOM(s), %d grype report(s))", req.allDir, htmlPath, csvPath, sbomCount, grypeCount)
		if openCmd != "" {
			if err := openFile(openCmd, htmlPath); err != nil {
				logx.Warnf("cannot open %s: %v", htmlPath, err)
			}
		}
	} else if openCmd != "" {
		logx.Warnf("--open requires --export <dir> (there is no scan.html to open)")
	}
	if req.csvPath != "" {
		if err := server.ExportCVEsCSV(req.csvPath); err != nil {
			return err
		}
		logx.Infof("CSV report exported to %s", req.csvPath)
	}
	if req.tarPath != "" {
		if err := tarGzDir(req.allDir, req.tarPath); err != nil {
			return err
		}
		logx.Infof("report tarball written to %s", req.tarPath)
	}
	return nil
}

// openFile launches the viewer command for a file. ${FILE} in the command is
// replaced with the file path; otherwise the path is appended as the last
// argument.
func openFile(command, file string) error {
	cmdStr := strings.ReplaceAll(command, "${FILE}", file)
	parts := strings.Fields(cmdStr)
	if len(parts) == 0 {
		return fmt.Errorf("empty open command")
	}
	args := parts[1:]
	if !strings.Contains(command, "${FILE}") {
		args = append(args, file)
	}
	cmd := exec.Command(parts[0], args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Start()
}

// defaultBrowserCommand returns the platform command that opens a URL in the
// default browser.
func defaultBrowserCommand() string {
	switch runtime.GOOS {
	case "darwin":
		return "open"
	case "windows":
		return "cmd /c start"
	default:
		return "xdg-open"
	}
}

// maybeOpenBrowser opens the local web UI in the default browser right after
// the HTTP server starts. It is skipped with --no-open-browser, inside a pod
// (KUBERNETES_SERVICE_HOST) and in non-interactive runs (no terminal on
// stdin, e.g. systemd); failures never block the scan.
func maybeOpenBrowser(port int, disabled bool) {
	if disabled {
		logx.Infof("browser auto-open skipped (--no-open-browser)")
		return
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return // inside a pod: there is no browser to open
	}
	if !isTerminal(os.Stdin) {
		return // non-interactive run: do not spawn a browser
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/", port)
	logx.Infof("opening the web UI at %s ...", url)
	if err := openFile(defaultBrowserCommand(), url); err != nil {
		logx.Warnf("cannot open the web UI: %v (open %s manually)", err, url)
	}
}

// fatalf logs the message through logx (with the caller's file and line)
// and exits with status 1 — the logx equivalent of log.Fatalf, keeping every
// fatal line in the same format as the rest of the log output.
func fatalf(format string, args ...any) {
	logx.Errorf(format, args...)
	os.Exit(1)
}

// checkForUpdate verifies at startup whether a newer artifactor release
// exists on GitHub and, when the user confirms, replaces the running binary
// with the release asset. It is skipped when disabled by
// --no-check-update-version, when running inside a pod (the installed
// deployment or the in-cluster scan pod, signaled by KUBERNETES_SERVICE_HOST
// or the internal --hold flag) and on non-semver builds ("dev"). Failures
// never block the program: they are logged and the scan proceeds.
func checkForUpdate(ctx context.Context, disabled, hold, insecure bool) {
	if disabled {
		logx.Infof("update check skipped (--no-check-update-version)")
		return
	}
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" || hold {
		return // running inside a pod: updates are handled by the deploy, not in place
	}
	logx.Infof("checking for a newer artifactor version ...")
	rel, err := selfupdate.LatestRelease(ctx, insecure)
	if err != nil {
		logx.Debugf("update check: %v", err)
		return
	}
	newer, err := selfupdate.IsNewer(version, rel.Version)
	if err != nil {
		logx.Debugf("update check skipped: %v", err)
		return
	}
	if !newer {
		logx.Debugf("already running the latest artifactor version (%s)", version)
		return
	}
	if !isTerminal(os.Stdin) {
		logx.Warnf("a newer artifactor version is available: %s (run interactively to update)", rel.Version)
		return
	}
	logx.Infof("new artifactor version available: %s (running %s)", rel.Version, version)
	if !askYN("update now?") {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		logx.Warnf("update failed: %v", err)
		return
	}
	logx.Infof("downloading artifactor %s (%s) ...", rel.Version, rel.AssetName)
	if err := rel.Apply(ctx, exe, insecure); err != nil {
		logx.Warnf("update failed: %v", err)
		return
	}
	logx.Infof("artifactor updated to %s; restart the command to use the new version", rel.Version)
}

// isTerminal reports whether f is a character device (i.e. an interactive
// terminal), where yes/no prompts make sense.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// setLogPrefix configures the std logger prefix used by every log line:
// "artifactor: " plus "[customer/cluster]" (from --customer-name and
// --cluster-name) when at least one of the two is set.
func setLogPrefix(customerName, clusterName string) {
	prefix := "artifactor: "
	if customerName != "" || clusterName != "" {
		prefix = fmt.Sprintf("artifactor: [%s/%s] ", customerName, clusterName)
	}
	log.SetPrefix(prefix)
}

// parseImagePullPolicy validates a --image-pull-policy value and returns it
// normalized (Always, IfNotPresent or Never).
func parseImagePullPolicy(s string) (string, error) {
	switch s {
	case "Always", "IfNotPresent", "Never":
		return s, nil
	}
	return "", fmt.Errorf("invalid image pull policy %q (use Always, IfNotPresent or Never)", s)
}

// splitNamespaces parses a comma-separated namespace list, trimming spaces,
// dropping empties and duplicates.
func splitNamespaces(csv string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, dup := seen[part]; dup {
			continue
		}
		seen[part] = struct{}{}
		out = append(out, part)
	}
	return out
}

// defaultDBDir is the default --db-dir: the grype CLI's own database
// directory (~/.cache/grype/db on Linux), so an existing grype database is
// reused instead of downloaded a second time. Mirrors the grype CLI default
// (the user cache dir, falling back to $HOME/.cache).
// podNamespace returns the namespace of the pod (in-cluster service
// account); empty when not running in a pod.
func podNamespace() string {
	data, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// podIdentity names this instance in the leader lease: the pod name
// (HOSTNAME) or the machine hostname.
func podIdentity() string {
	if name := os.Getenv("HOSTNAME"); name != "" {
		return name
	}
	if name, err := os.Hostname(); err == nil {
		return name
	}
	return "artifactor"
}

func defaultDBDir() string {
	if dir, err := os.UserCacheDir(); err == nil {
		return filepath.Join(dir, "grype", "db")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".cache", "grype", "db")
	}
	return "grype-db"
}

func envStr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return fallback
}
