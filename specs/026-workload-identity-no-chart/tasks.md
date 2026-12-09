# Tasks: workload identity configurável no chart (issue #15)

- [x] `specs/026-workload-identity-no-chart/`: spec.md + plan.md + tasks.md
- [x] `chart/artifactor/values.yaml`: `serviceAccount.annotations`,
      `podLabels`, `podAnnotations`
- [x] `chart/artifactor/templates/serviceaccount.yaml`: annotations
      condicionais
- [x] `chart/artifactor/templates/deployment.yaml`: podAnnotations +
      podLabels somados aos selector labels (selector intacto)
- [x] `chart/artifactor/README.md`: tabela + seção "Cloud registry
      authentication" (IRSA/GKE/Entra)
- [x] AGENTS.md (seções 2/11)
- [x] `helm template` (defaults + sets dos três providers) + build/vet/test
