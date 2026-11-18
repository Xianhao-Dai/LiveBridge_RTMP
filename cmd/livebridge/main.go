package main

import (
	"flag"
	"log"

	"LiveBridge_RTMP/internal/app/livebridge"
)

func main() {
	address := flag.String("listen", ":8080", "RTMP listen address")
	flag.Parse()

	server := livebridge.NewServer(*address)
	if err := server.RunLoop(); err != nil {
		log.Fatal(err)
	}
}
