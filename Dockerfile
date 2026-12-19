FROM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS builder
# Build with the go.mod toolchain line (Renovate bumps it for Go security fixes), downloading it when this image's Go is older.
ENV GOTOOLCHAIN=auto

WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . ./

# The release and preview workflows pass VERSION (X.Y.Z, X.Y.Z-rcN, main-<sha7> or
# pr-<number>-<sha7>). A static binary: the production image has no libc.
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /demo-inbox .

FROM gcr.io/distroless/static-debian13@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a AS production

ARG VERSION=dev
LABEL org.opencontainers.image.title="demo-inbox" \
	org.opencontainers.image.description="Receives effector-webhook deliveries and shows them on a page" \
	org.opencontainers.image.url="https://github.com/compliance-framework/demo-inbox" \
	org.opencontainers.image.licenses="AGPL-3.0" \
	org.opencontainers.image.version="${VERSION}"

COPY --from=builder /demo-inbox /demo-inbox
# Inside the container it listens on every interface so the compose network can reach it.
# Publish it on loopback only (127.0.0.1:8090:8080): the inbox has no auth of its own.
ENV INBOX_ADDR=:8080
EXPOSE 8080
USER 65532:65532

ENTRYPOINT ["/demo-inbox"]
