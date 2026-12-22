# Optional limits for Go builds and tests: 8 GiB of address space per process and 4 parallel jobs. Apply them with make GO_ENV='source scripts/env.sh &&'.
ulimit -v 8388608
export GOFLAGS="-p=4"
