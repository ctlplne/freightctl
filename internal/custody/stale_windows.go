package custody

// Windows network shares report a lost handle as an ordinary I/O error;
// the storage is reopened only by restarting the service.
func staleHandle(error) bool { return false }
