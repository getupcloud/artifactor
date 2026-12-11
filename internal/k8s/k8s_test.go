package k8s

import (
	"context"
	"testing"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func ctrl(controller bool, kind, name string) metav1.OwnerReference {
	return metav1.OwnerReference{APIVersion: "apps/v1", Kind: kind, Name: name, Controller: &controller}
}

func TestControllerFor(t *testing.T) {
	rsOwners := map[string]string{"web/nginx-abc123": "deployment/nginx"}
	jobOwners := map[string]string{"batch/migrate-123": "cronjob/migrate"}

	cases := []struct {
		name string
		pod  *corev1.Pod
		want string
	}{
		{"replicaset resolves to deployment",
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "web", OwnerReferences: []metav1.OwnerReference{ctrl(true, "ReplicaSet", "nginx-abc123")}}},
			"deployment/nginx"},
		{"unknown replicaset falls back to itself",
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "web", OwnerReferences: []metav1.OwnerReference{ctrl(true, "ReplicaSet", "other")}}},
			"replicaset/other"},
		{"statefulset direct",
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "db", OwnerReferences: []metav1.OwnerReference{ctrl(true, "StatefulSet", "pg")}}},
			"statefulset/pg"},
		{"daemonset direct",
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "kube-system", OwnerReferences: []metav1.OwnerReference{ctrl(true, "DaemonSet", "kube-proxy")}}},
			"daemonset/kube-proxy"},
		{"job resolves to cronjob",
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "batch", OwnerReferences: []metav1.OwnerReference{ctrl(true, "Job", "migrate-123")}}},
			"cronjob/migrate"},
		{"unknown job falls back to itself",
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "batch", OwnerReferences: []metav1.OwnerReference{ctrl(true, "Job", "other")}}},
			"job/other"},
		{"no controller owner -> pod itself",
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "bare", Namespace: "ns"}},
			"pod/bare"},
		{"non-controller owner ignored -> pod itself",
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "p2", Namespace: "ns", OwnerReferences: []metav1.OwnerReference{ctrl(false, "ReplicaSet", "x")}}},
			"pod/p2"},
	}
	for _, tc := range cases {
		if got := controllerFor(tc.pod, rsOwners, jobOwners); got != tc.want {
			t.Errorf("%s: controllerFor = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestControllerRef(t *testing.T) {
	refs := []metav1.OwnerReference{ctrl(false, "ConfigMap", "cm"), ctrl(true, "ReplicaSet", "rs")}
	got := controllerRef(refs)
	if got == nil || got.Kind != "ReplicaSet" {
		t.Fatalf("controllerRef = %v", got)
	}
	if controllerRef([]metav1.OwnerReference{ctrl(false, "X", "y")}) != nil {
		t.Fatal("expected nil for no controller ref")
	}
}

func TestNamespaces(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "zulu"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "alpha"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}},
	)
	c := &Client{cs: cs}
	got, err := c.Namespaces(context.Background())
	if err != nil {
		t.Fatalf("Namespaces: %v", err)
	}
	want := []string{"alpha", "kube-system", "zulu"}
	if len(got) != len(want) {
		t.Fatalf("Namespaces = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Namespaces = %v, want %v", got, want)
		}
	}
}

func TestDiscoverNamespaceFilter(t *testing.T) {
	pod := func(name, ns, image string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Image: image}}},
		}
	}
	cs := fake.NewSimpleClientset(
		pod("a", "ns-a", "img-a:1"),
		pod("b", "ns-b", "img-b:1"),
		pod("c", "ns-c", "img-c:1"),
	)
	c := &Client{cs: cs}
	ctx := context.Background()

	disc, err := c.Discover(ctx, []string{"ns-a", "ns-b"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(disc.Images) != 2 || disc.Images[0] != "img-a:1" || disc.Images[1] != "img-b:1" {
		t.Fatalf("filtered images = %v, want [img-a:1 img-b:1]", disc.Images)
	}

	disc, err = c.Discover(ctx, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(disc.Images) != 3 {
		t.Fatalf("unfiltered images = %v, want 3", disc.Images)
	}

	disc, err = c.Discover(ctx, []string{"ns-c"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(disc.Images) != 1 || disc.Images[0] != "img-c:1" {
		t.Fatalf("ns-c images = %v", disc.Images)
	}
}

func TestDiscoverLabelSelector(t *testing.T) {
	pod := func(name, ns, image, app string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{"app": app}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Image: image}}},
		}
	}
	cs := fake.NewSimpleClientset(
		pod("a", "ns-a", "img-a:1", "web"),
		pod("b", "ns-a", "img-b:1", "db"),
		pod("c", "ns-b", "img-c:1", "web"),
	)
	c := &Client{cs: cs}
	ctx := context.Background()

	// the selector restricts the discovered pods (the empty selector keeps
	// the current behavior: all pods are selected)
	disc, err := c.Discover(ctx, nil, "app=web")
	if err != nil {
		t.Fatal(err)
	}
	if len(disc.Images) != 2 || disc.Images[0] != "img-a:1" || disc.Images[1] != "img-c:1" {
		t.Fatalf("selector images = %v, want [img-a:1 img-c:1]", disc.Images)
	}

	disc, err = c.Discover(ctx, []string{"ns-a"}, "app=web")
	if err != nil {
		t.Fatal(err)
	}
	if len(disc.Images) != 1 || disc.Images[0] != "img-a:1" {
		t.Fatalf("selector+namespace images = %v, want [img-a:1]", disc.Images)
	}
}

func TestDiscoverJobOwnerChain(t *testing.T) {
	// a pod owned by a Job owned by a CronJob reports the CronJob as its
	// controller; a standalone Job reports itself
	controller := true
	cs := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: "batch", OwnerReferences: []metav1.OwnerReference{ctrl(true, "Job", "cron-migrate-123")}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Image: "img-a:1"}}},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "p2", Namespace: "batch", OwnerReferences: []metav1.OwnerReference{ctrl(true, "Job", "once-off")}},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Image: "img-b:1"}}},
		},
		&batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Name: "cron-migrate-123", Namespace: "batch",
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: "migrate", Controller: &controller}}},
		},
		&batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Name: "once-off", Namespace: "batch"},
		},
	)
	c := &Client{cs: cs}
	disc, err := c.Discover(context.Background(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Instance{
		"img-a:1": {Namespace: "batch", Controller: "cronjob/migrate"},
		"img-b:1": {Namespace: "batch", Controller: "job/once-off"},
	}
	for img, wantInst := range want {
		insts := disc.Instances[img]
		if len(insts) != 1 || insts[0] != wantInst {
			t.Errorf("instances of %s = %v, want [%v]", img, insts, wantInst)
		}
	}
}

func TestAppendInstanceDedup(t *testing.T) {
	list := appendInstance(nil, Instance{Namespace: "a", Controller: "deployment/x"})
	list = appendInstance(list, Instance{Namespace: "a", Controller: "deployment/x"})
	list = appendInstance(list, Instance{Namespace: "b", Controller: "deployment/x"})
	if len(list) != 2 {
		t.Fatalf("list = %v, want 2 deduped entries", list)
	}
}
