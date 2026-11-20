//go:build !race

package policy

// raceEnabled lets the heavy tests shrink their inputs under the race detector.
const raceEnabled = false
