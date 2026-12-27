package mcpclient

import "context"

// ListResources returns a complete resource inventory. Peers without this
// method are treated as exposing no resources.
func (c *Client) ListResources(ctx context.Context) ([]LiveResource, error) {
	return c.ListResourcesWithMeta(ctx, nil)
}

// ListResourcesWithMeta sends an optional _meta object on every resources/list page.
func (c *Client) ListResourcesWithMeta(ctx context.Context, meta map[string]any) ([]LiveResource, error) {
	return listInventory(ctx, c, listResources, meta, func(resource LiveResource) bool {
		return resource.URI != "" && resource.Name != ""
	})
}

// ListResourceTemplates returns a complete resource template inventory.
// Peers without this method are treated as exposing no resource templates.
func (c *Client) ListResourceTemplates(ctx context.Context) ([]LiveResourceTemplate, error) {
	return listInventory(ctx, c, listTemplates, nil, func(template LiveResourceTemplate) bool {
		return template.URITemplate != "" && template.Name != ""
	})
}

// ReadResource sends the URI over MCP stdio and preserves the matching reply.
func (c *Client) ReadResource(ctx context.Context, uri string) (ReadResourceResult, error) {
	var result ReadResourceResult
	err := c.operate(ctx, func() error {
		if !c.initialized {
			return ErrHandshakeFailed
		}
		r, err := c.exchange("resources/read", struct {
			URI string `json:"uri"`
		}{URI: uri})
		if err != nil {
			return err
		}
		result.RawFrame = r.frame
		if r.err != nil {
			return r.err
		}
		if !result.decode(r.result) {
			result.Contents = nil
			c.stop(ErrProtocolViolation)
			return ErrProtocolViolation
		}
		return nil
	})
	return result, err
}
