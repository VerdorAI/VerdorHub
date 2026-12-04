module github.com/VerdorAI/VerdorHub

go 1.26.0

replace (
	github.com/bamboo-services/bamboo-base-go/application/v2 => ../../bamboo-service/bamboo-base/application
	github.com/bamboo-services/bamboo-base-go/foundation/v2 => ../../bamboo-service/bamboo-base/foundation
	github.com/bamboo-services/bamboo-base-go/plugins/database/adapter/postgres/v2 => ../../bamboo-service/bamboo-base/plugins/database/adapter/postgres
	github.com/bamboo-services/bamboo-base-go/plugins/database/adapter/sqlite/v2 => ../../bamboo-service/bamboo-base/plugins/database/adapter/sqlite
	github.com/bamboo-services/bamboo-base-go/plugins/database/v2 => ../../bamboo-service/bamboo-base/plugins/database
)

require (
	connectrpc.com/connect v1.21.1
	github.com/bamboo-services/bamboo-base-go/application/v2 v2.0.0
	github.com/bamboo-services/bamboo-base-go/foundation/v2 v2.0.0
	github.com/bamboo-services/bamboo-base-go/plugins/database/adapter/postgres/v2 v2.0.0
	github.com/bamboo-services/bamboo-base-go/plugins/database/adapter/sqlite/v2 v2.0.0
	github.com/coder/websocket v1.8.15
	github.com/flynn/noise v1.1.0
	github.com/golang-jwt/jwt/v5 v5.4.0
	github.com/google/uuid v1.6.0
	github.com/hashicorp/yamux v0.1.2
	golang.org/x/crypto v0.59.0
	golang.org/x/net v0.63.0
	golang.org/x/time v0.16.0
	google.golang.org/protobuf v1.36.12
	gorm.io/gorm v1.31.2
)

require (
	github.com/bamboo-services/bamboo-base-go/plugins/database/v2 v2.0.0 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.13.0 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/jinzhu/now v1.1.5 // indirect
	github.com/libtnb/sqlite v1.2.0 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/rogpeppe/go-internal v1.16.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	gorm.io/driver/postgres v1.6.3 // indirect
	modernc.org/libc v1.73.4 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.11.0 // indirect
	modernc.org/sqlite v1.53.0 // indirect
)
