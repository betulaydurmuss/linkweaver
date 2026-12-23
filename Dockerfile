FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/linkweaver ./cmd/linkweaver

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/linkweaver /usr/local/bin/linkweaver
USER nonroot:nonroot
EXPOSE 8770
ENTRYPOINT ["/usr/local/bin/linkweaver"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8770", "-listen-any"]
