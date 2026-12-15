## Summary

## Checklist

- [ ] `gofmt -l .` prints nothing
- [ ] `go vet ./...` and `golangci-lint run ./...` are clean
- [ ] `go test ./...` passes, with tests for new behaviour
- [ ] Permission-bit tests are skipped on Windows, not removed
- [ ] README or docs updated if flags, output or exit codes changed
