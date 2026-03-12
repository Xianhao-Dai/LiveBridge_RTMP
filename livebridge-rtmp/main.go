package main

import (
	"LiveBridge_RTMP/internal"
)

func main() {
	server := internal.NewServer(":8080")
	server.RunLoop()
}
