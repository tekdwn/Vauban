# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/vauban-server ./cmd/vauban-server && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/starfort      ./cmd/starfort && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/sapper        ./cmd/sapper && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/vauban-ctl    ./cmd/vauban-ctl

FROM alpine:3.21
RUN apk add --no-cache ca-certificates socat curl && \
    addgroup -S vauban && adduser -S -G vauban vauban

COPY --from=builder /out/vauban-server /usr/local/bin/vauban-server
COPY --from=builder /out/starfort      /usr/local/bin/starfort
COPY --from=builder /out/sapper        /usr/local/bin/sapper
COPY --from=builder /out/vauban-ctl    /usr/local/bin/vauban-ctl

USER vauban
ENTRYPOINT ["/usr/local/bin/vauban-server"]
