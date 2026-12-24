.PHONY: build test vet run clean

BIN := aquiles

build:
	go build -o $(BIN) ./cmd/aquiles

test:
	go test ./...

vet:
	go vet ./...

run: build
	./$(BIN) -addr :8787 -engagement configs/engagement.example.json

clean:
	rm -f $(BIN)
