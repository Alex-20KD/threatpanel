SHELL := /bin/bash

BIN      := bin/threatpanel
VERSION  ?= $(shell git describe --tags --abbrev=0 --dirty 2>/dev/null || echo 1.0.0-dev)
COMMIT   ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(BUILD_DATE)
NPM_DEPS := web/node_modules/.package-lock.json

.PHONY: help deps frontend build test dev-backend dev-frontend doctor clean

help:
	@echo "ThreatPanel — objetivos disponibles:"
	@echo "  make build         Compila el frontend y el binario en $(BIN)"
	@echo "  make test          Ejecuta go vet, pruebas Go y build del frontend"
	@echo "  make dev-backend   Arranca el servidor Go en :8787 (usa el frontend embebido)"
	@echo "  make dev-frontend  Arranca Vite en :5173 con proxy /api -> :8787"
	@echo "  make doctor        Ejecuta 'threatpanel doctor' con la configuración actual"
	@echo "  make deps          Instala las dependencias del frontend (npm ci)"
	@echo "  make frontend      Compila el frontend a internal/web/dist"
	@echo "  make clean         Elimina el binario compilado (bin/)"

deps: $(NPM_DEPS)

$(NPM_DEPS): web/package.json web/package-lock.json
	cd web && npm ci --no-audit --no-fund

frontend: $(NPM_DEPS)
	cd web && npm run build

build: frontend
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/threatpanel

test: $(NPM_DEPS)
	go vet ./...
	go test ./...
	cd web && npm run build

dev-backend:
	go run ./cmd/threatpanel serve

dev-frontend: $(NPM_DEPS)
	cd web && npm run dev

doctor:
	go run ./cmd/threatpanel doctor

clean:
	rm -rf bin
