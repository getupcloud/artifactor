# syntax=docker/dockerfile:1

# Runtime image only: GoReleaser builds the static binary for each target
# architecture and stages it at <platform>/artifactor inside the Docker build
# context (see .goreleaser.yaml), so the copy uses $TARGETPLATFORM.
#
# The runtime base is distroless static (no shell, no package manager):
# the binary is static (CGO_ENABLED=0) and needs nothing from a distro, and
# a bare base keeps the image CVE-free (issue #33). The image ships CA
# certificates and tzdata; the user is nonroot = uid/gid 65532, matching
# runAsUser/runAsGroup of the deployment/chart and the OpenShift SCC.
#
# The `data` stage exists only to create /data writable for uid 65532, so a
# plain `docker run` without a volume still works (in Kubernetes an emptyDir
# is mounted over it, owned via fsGroup).
FROM alpine:3.24 AS data
RUN mkdir -p /data && chown 65532:65532 /data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=data --chown=65532:65532 /data /data
WORKDIR /data
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/artifactor /usr/local/bin/artifactor
ENV DB_DIR=/data/db \
    PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/artifactor", "scan"]
