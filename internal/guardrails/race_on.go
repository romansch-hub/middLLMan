//go:build race

package guardrails

// raceDetectorEnabled reports whether the race detector is active. The
// performance test uses a looser bound under -race: the detector's
// instrumentation dominates the measurement.
const raceDetectorEnabled = true
