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

func (inventoryFixtureSession) ListResources(context.Context) ([]mcpclient.LiveResource, error) {
	return nil, errors.New("unexpected resource inventory")
}
func (inventoryFixtureSession) ListResourceTemplates(context.Context) ([]mcpclient.LiveResourceTemplate, error) {
	return nil, errors.New("unexpected resource template inventory")
}

func (postVerifyInventorySession) ListResources(context.Context) ([]mcpclient.LiveResource, error) {
	return nil, errors.New("unexpected resource inventory")
}
func (postVerifyInventorySession) ListResourceTemplates(context.Context) ([]mcpclient.LiveResourceTemplate, error) {
	return nil, errors.New("unexpected resource template inventory")
}

func (signalFixtureSession) ListResources(context.Context) ([]mcpclient.LiveResource, error) {
	return nil, errors.New("unexpected resource inventory")
}
func (signalFixtureSession) ListResourceTemplates(context.Context) ([]mcpclient.LiveResourceTemplate, error) {
	return nil, errors.New("unexpected resource template inventory")
}
