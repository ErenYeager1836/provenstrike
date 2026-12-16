# Build a static provenstrike binary, then ship it on a minimal base that also
# carries the optional external tools (nmap). httpx/nuclei can be added by
# extending this image; provenstrike skips any tool that is not present.
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/provenstrike ./cmd/provenstrike

FROM alpine:3.20
RUN apk add --no-cache nmap ca-certificates && adduser -D -u 10001 striker
COPY --from=build /out/provenstrike /usr/local/bin/provenstrike
USER striker
WORKDIR /work
ENTRYPOINT ["provenstrike"]
CMD ["--help"]
