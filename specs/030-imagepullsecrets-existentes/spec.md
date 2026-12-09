# Spec: imagePullSecrets existentes no chart (issue #19)

## O quê

Hoje a única forma de dar um pull secret ao pod do artifactor é
`imagePullSecret.dockerconfigjson`, que coloca credenciais de registry em
**texto puro** nos values do Helm — valores que ficam gravados no Secret do
release e costumam ir para o Git em arquivos de values. O padrão do Helm é
referenciar secrets que **já existem** (criados por External Secrets, Vault,
Sealed Secrets etc.).

1. Adicionar `imagePullSecrets: []` (lista de `{name: ...}`) renderizada no
   `spec.template.spec.imagePullSecrets` do Deployment.
2. Manter `imagePullSecret.create` como alternativa; com ambos setados, o
   pod referencia a **união** (deduplicada).
3. README do chart: recomendar `imagePullSecrets` e avisar que
   `imagePullSecret.dockerconfigjson` guarda credenciais no release.

## Por quê

Credenciais em texto puro em values é uma prática rejeitada em reviews de
segurança e duplica secrets que já são geridos fora do chart (Eso/Vault).
Referenciar secrets existentes elimina a cópia em claro sem quebrar quem já
usa `imagePullSecret.create`.

## Requisitos

1. `values.yaml`: `imagePullSecrets: []` (documentado: nomes de Secrets já
   existentes no namespace do release; só para puxar a **imagem do
   artifactor** — as imagens escaneadas seguem usando os imagePullSecrets
   de cada pod); comentário do `imagePullSecret` passa a apontar a
   alternativa.
2. Helper `artifactor.imagePullSecretNames` em `_helpers.tpl`: lista
   resultante = nomes de `imagePullSecrets` (entradas com `name` não-vazio)
   + o secret do `imagePullSecret` (`.name` se setado, senão
   `<fullname>-image-token`) quando `create` **ou** `.name` — deduplicada
   (`uniq`).
3. `deployment.yaml`: o bloco `imagePullSecrets:` passa a usar o helper (só
   renderiza quando a lista não é vazia).
4. Comportamento atual preservado: `--set
   imagePullSecrets[0].name=my-secret` renderiza `my-secret` no pod e **não
   cria Secret**; `imagePullSecret.create=true` continua criando o Secret e
   referenciando; ambos juntos → os dois nomes.
5. `deploy/` regenerado via `make manifests` (ADR-0006): o output do
   caminho `install` não muda (a geração não seta `imagePullSecrets`).
6. README do chart: linha nova na tabela de configuração + exemplo/nota
   recomendando `imagePullSecrets`.

## Critérios de aceite

- `--set imagePullSecrets[0].name=my-secret` renderiza o nome no
  `spec.template.spec.imagePullSecrets` e não cria Secret.
- `imagePullSecret.create=true` inalterado; ambos juntos renderizam os dois
  nomes.
- README do chart atualizado.
- `helm lint`, `make manifests` idempotente, `install_test.go` e `make test`
  verdes.

## Riscos

- Nenhum: `imagePullSecrets: []` default não altera o render de quem já usa
  o chart; a mudança é aditiva.
