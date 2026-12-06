module lds.li/flykms

go 1.27.4

require (
	connectrpc.com/connect/v2 v2.0.2
	github.com/go-jose/go-jose/v4 v4.1.8
	go.yaml.in/yaml/v3 v3.0.6
	google.golang.org/protobuf v1.36.12
	lds.li/flykms/client v0.0.0
	lds.li/oauth2ext v0.4.0
)

require golang.org/x/oauth2 v0.37.0 // indirect

replace lds.li/flykms/client => ./client
