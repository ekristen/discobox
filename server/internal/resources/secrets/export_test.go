package secrets

// SetSTSEndpoint points session minting at a test server, and returns what
// puts it back.
func SetSTSEndpoint(endpoint func(region string) string) func() {
	previous := stsEndpoint
	stsEndpoint = endpoint
	return func() { stsEndpoint = previous }
}
