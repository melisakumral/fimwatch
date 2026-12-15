# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/fimwatch ./cmd/fimwatch

FROM alpine:3.25
RUN adduser -D -H -u 10001 fimwatch
COPY --from=build /out/fimwatch /usr/local/bin/fimwatch
USER fimwatch
EXPOSE 7979
# Inside the container the dashboard must listen on all interfaces; publish
# the port on the host loopback only (see deploy/docker-compose.yml). The
# default command runs the self-contained demo tree.
ENTRYPOINT ["fimwatch"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:7979", "-allow-remote"]
