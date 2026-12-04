FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY client/go.mod client/go.sum ./client/
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-s -o /flykms ./cmd/flykms

# Root: the Fly machine API socket (/.fly/api) is root-only, and the VM
# is single-purpose.
FROM gcr.io/distroless/static-debian12
COPY --from=build /flykms /flykms
ENTRYPOINT ["/flykms", "serve"]
