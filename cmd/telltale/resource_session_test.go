package main

import (
	"context"
	"errors"

	"github.com/Timatoot/telltale/internal/mcpclient"
)

// Existing inventory-only test peers must reject unexpected resource reads.
func (inventoryFixtureSession) ReadResource(context.Context, string) (mcpclient.ReadResourceResult, error) {
	return mcpclient.ReadResourceResult{}, errors.New("unexpected resource read")
}

func (postVerifyInventorySession) ReadResource(context.Context, string) (mcpclient.ReadResourceResult, error) {
	return mcpclient.ReadResourceResult{}, errors.New("unexpected resource read")
}

func (signalFixtureSession) ReadResource(context.Context, string) (mcpclient.ReadResourceResult, error) {
	return mcpclient.ReadResourceResult{}, errors.New("unexpected resource read")
}
