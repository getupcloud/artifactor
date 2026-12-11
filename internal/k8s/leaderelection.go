package k8s

import (
	"context"
	"fmt"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

// LeaderLeaseName is the coordination lease used to elect the scan leader
// among replicas (only the leader runs scans; the others serve the
// restored state).
const LeaderLeaseName = "artifactor-leader"

// RunLeaderElection acquires the scan-leader Lease in namespace (identity
// names this instance in the lock, e.g. the pod name) and blocks until ctx
// is canceled. onStarted is called when this instance becomes the leader
// (again on re-acquisition), onStopped when leadership is lost. It returns
// an error when the lease cannot be created (e.g. missing RBAC) — callers
// degrade to single-leader behavior.
func (c *Client) RunLeaderElection(ctx context.Context, namespace, identity string, onStarted, onStopped func()) error {
	// pre-flight: without RBAC for the lease the elector would retry
	// silently forever and this instance would never lead — fail fast
	// instead so the caller can degrade to a single leader.
	_, err := c.cs.CoordinationV1().Leases(namespace).Create(ctx, &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: LeaderLeaseName},
	}, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create leader lease: %w", err)
	}

	le, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock: &resourcelock.LeaseLock{
			LeaseMeta:  metav1.ObjectMeta{Name: LeaderLeaseName, Namespace: namespace},
			Client:     c.cs.CoordinationV1(),
			LockConfig: resourcelock.ResourceLockConfig{Identity: identity},
		},
		LeaseDuration:   15 * time.Second,
		RenewDeadline:   10 * time.Second,
		RetryPeriod:     2 * time.Second,
		ReleaseOnCancel: true,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(context.Context) { onStarted() },
			OnStoppedLeading: onStopped,
		},
		Name: LeaderLeaseName,
	})
	if err != nil {
		return fmt.Errorf("create leader elector: %w", err)
	}
	le.Run(ctx) // blocks until ctx is done
	return nil
}
