package main

import "testing"

func TestWorkerJobs(t *testing.T) {
	for _, tc := range []struct{ cpus, workers, want int }{{16, 1, 4}, {8, 4, 2}, {7, 3, 2}, {2, 4, 1}} {
		if got := workerJobs(tc.cpus, tc.workers); got != tc.want {
			t.Errorf("workerJobs(%d,%d) = %d, want %d", tc.cpus, tc.workers, got, tc.want)
		}
	}
}
