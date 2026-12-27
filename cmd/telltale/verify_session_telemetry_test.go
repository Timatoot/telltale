package main

import (
	"context"
	"time"

	"github.com/Timatoot/telltale/internal/sandbox"
)

func (inventoryFixtureSession) ArmTelemetry() {}
func (inventoryFixtureSession) BeginCallWindow(string) uint64 {
	return 1
}
func (inventoryFixtureSession) EndCallWindow(uint64) sandbox.CallTelemetry {
	return sandbox.CallTelemetry{}
}
func (inventoryFixtureSession) WaitFSSettle(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) {
	return nil, nil
}
func (inventoryFixtureSession) SeccompActive() bool { return false }

func (postVerifyInventorySession) ArmTelemetry() {}
func (postVerifyInventorySession) BeginCallWindow(string) uint64 {
	return 1
}
func (postVerifyInventorySession) EndCallWindow(uint64) sandbox.CallTelemetry {
	return sandbox.CallTelemetry{}
}
func (postVerifyInventorySession) WaitFSSettle(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) {
	return nil, nil
}
func (postVerifyInventorySession) SeccompActive() bool { return false }

func (signalFixtureSession) ArmTelemetry() {}
func (signalFixtureSession) BeginCallWindow(string) uint64 {
	return 1
}
func (signalFixtureSession) EndCallWindow(uint64) sandbox.CallTelemetry {
	return sandbox.CallTelemetry{}
}
func (signalFixtureSession) WaitFSSettle(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) {
	return nil, nil
}
func (signalFixtureSession) SeccompActive() bool { return false }
