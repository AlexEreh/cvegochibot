# syntax=docker/dockerfile:1

# Builder: mirrors `make build-static` exactly (see Makefile) — the project
# has no cgo dependency (modernc.org/sqlite is pure Go), so CGO_ENABLED=0
# alone yields a fully static binary with no runtime library dependencies,
# suitable for a scratch-like final stage.
FROM golang:1.26-bookworm AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# No default values here deliberately — BuildKit auto-populates these from
# the build target platform (native by default, or --platform/TARGETPLATFORM
# under buildx). A literal default (e.g. "=amd64") suppresses that automatic
# injection entirely, silently forcing every build onto one architecture
# regardless of the host — verified this actually happens: it produces an
# amd64 binary inside an arm64-tagged image on an arm64 build host, which
# then only runs there by accident (e.g. under Rosetta/qemu emulation) and
# fails outright with "exec format error" without it.
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/cvegochibot ./cmd/bot

# Final stage: distroless static base (ca-certificates only, no shell, no
# package manager) — the sources package talks HTTPS to NVD/GHSA/FSTEC/KEV,
# so CA certs are required; nothing else the binary needs. Runs as root
# (distroless's numeric :nonroot user would need the SQLite data volume
# pre-chowned, which plain `docker volume create` doesn't do) — this image
# is for local/test use via docker-compose.yml, not the hardened path; see
# deploy/systemd/ for the sandboxed production deployment.
FROM gcr.io/distroless/static-debian12:latest
COPY --from=build /out/cvegochibot /usr/local/bin/cvegochibot
ENTRYPOINT ["/usr/local/bin/cvegochibot"]
CMD ["-config", "/etc/cvegochibot/config.yaml"]
