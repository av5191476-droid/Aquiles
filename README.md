# Aquiles

**Orquestador de pruebas de seguridad autorizadas.** Aquiles coordina reconocimiento y
testing autónomo contra objetivos que tú posees o tienes **permiso escrito** para evaluar.
Su diseño sigue el diagrama ARTEX: un plano de control de tareas, un motor de testing
autónomo, un almacén de activos y hallazgos, y un registro de evidencia de tráfico.

> ⚠️ **Uso autorizado únicamente.** Aquiles no toca ningún objetivo que no esté declarado
> en un *engagement* (alcance firmado) cargado. Úsalo solo contra sistemas propios o con
> autorización explícita. Las pruebas no autorizadas son ilegales en la mayoría de las
> jurisdicciones.

---

## Arquitectura

Cada caja del diagrama corresponde a un archivo real del proyecto:

| Grupo (diagrama) | Componente | Archivo |
|---|---|---|
| **Task control** | HTTP API | `internal/control/server.go` |
| | Task manager | `internal/control/manager.go` |
| | Task orchestration | `internal/control/orchestration.go` |
| | API client / Task console | `web/api.ts`, `web/function/console.ts` |
| **Autonomous testing** | Task engine | `internal/engine/engine.go` |
| | Planner | `internal/engine/planner.go` |
| | Worker | `internal/engine/worker.go` |
| | Tool registry | `internal/engine/tools.go` (+ `builtins.go`) |
| | Model provider | `internal/engine/provider.go` |
| | Stateful wire tools | `internal/engine/wiretools.go` |
| | Docker sandbox | `internal/engine/docker.go` |
| **Assets & findings** | Security database | `internal/assets/db.go` |
| | Task records | `internal/assets/tasks.go` |
| | Asset graph | `internal/assets/assets.go` |
| | Coverage frontier | `internal/assets/coverage_frontier.go` |
| | Exploration graph | `internal/assets/exploration.go` |
| **Traffic evidence** | Traffic recorder | `internal/traffic/traffic.go` |
| | Traffic signals | `internal/traffic/signals.go` |
| | Causal analysis | `internal/traffic/causal.go` |
| | Stateful guard | `internal/traffic/stateful_guard.go` |
| | Intercept rules | `internal/traffic/intercept.go` |
| **Núcleo de seguridad** | Scope guard (autorización) | `internal/scope/scope.go` |

### Cómo fluye una tarea

```
operador ──▶ HTTP API ──▶ Task manager ──┐ (verifica ALCANCE antes de iniciar)
                                          ▼
                                     Task engine
                              plan ◀──┘      └──▶ coordina workers
                                │                      │
                             Planner ◀── Model provider │
                                │                       ▼
                                └────────────────▶  Worker ──▶ Tool registry
                                                        │         └─▶ builtins / Docker sandbox
                                                        ▼
                               ┌── Security DB (assets, findings, tasks) ──┐
                               └── Traffic recorder (signals, causal) ──────┘
```

El motor itera **planificar → ejecutar** por cada objetivo, expandiéndose por la
*coverage frontier* (los servicios nuevos que descubre se vuelven objetivos), hasta
agotar el presupuesto de pasos o completar el objetivo.

---

## Modelo de seguridad (defensa en profundidad)

1. **Scope guard** (`internal/scope`): cada acceso a un objetivo se verifica contra el
   engagement. Las reglas de denegación ganan sobre las de permiso; lo no declarado se
   deniega por defecto; hay ventana temporal y referencia de autorización obligatoria.
2. **Stateful guard** (`internal/traffic/stateful_guard.go`): límite de tasa y de
   concurrencia por objetivo (token bucket) para no saturar sistemas.
3. **Intercept rules** (`internal/traffic/intercept.go`): bloquea o redacta contenido
   peligroso en peticiones con estado (p. ej. `DROP TABLE`, `rm -rf /`, cabeceras de
   autorización). Trae reglas conservadoras por defecto.
4. **Docker sandbox** (`internal/engine/docker.go`): las herramientas externas corren en
   contenedores sin privilegios, FS de solo lectura, `cap-drop ALL`, red controlada y
   límites de CPU/memoria. **Desactivado por defecto** (modo *dry-run*).
5. **Herramientas integradas de solo lectura**: port-scan (TCP connect), http-probe y
   tls-inspect. Nada intrusivo. Toda petición queda registrada como evidencia.

---

## Requisitos

- Go 1.22+
- (Opcional) Docker, solo si activas el sandbox de herramientas externas.
- (Opcional) Deno o Node, para la consola web (`web/function/console.ts`).

## Compilar y probar

```bash
go build ./...
go test ./...
go build -o aquiles ./cmd/aquiles
```

## Ejecutar

```bash
# Arranca con un engagement precargado:
./aquiles -addr :8787 -engagement configs/engagement.example.json

# Banderas útiles:
#   -rate 120          máx. peticiones con estado por objetivo/minuto
#   -inflight 4        máx. concurrencia por objetivo
#   -max-steps 50      máx. ejecuciones de herramienta por tarea
#   -enable-sandbox    ejecuta herramientas externas en Docker (por defecto dry-run)
```

Si no precargas un engagement, el servidor arranca pero **rechaza todo trabajo** hasta que
cargues uno con `POST /v1/engagement`.

## API HTTP

| Método | Ruta | Descripción |
|---|---|---|
| `GET` | `/healthz` | estado del servicio |
| `POST` | `/v1/engagement` | cargar alcance (JSON de engagement) |
| `GET` | `/v1/engagement` | ver el alcance activo |
| `POST` | `/v1/tasks` | iniciar tarea `{objective, target}` (verifica alcance) |
| `GET` | `/v1/tasks` | listar tareas |
| `GET` | `/v1/tasks/{id}` | ver una tarea y su traza de auditoría |
| `DELETE` | `/v1/tasks/{id}` | cancelar una tarea en ejecución |
| `POST` | `/v1/campaigns` | lanzar una campaña `{name, objective, targets[]}` |
| `GET` | `/v1/findings?min_severity=high` | listar hallazgos |
| `GET` | `/v1/assets` | listar activos descubiertos |
| `GET` | `/v1/stats` | contadores del engagement |

### Ejemplo rápido (curl)

```bash
curl -s -X POST localhost:8787/v1/tasks \
  -d '{"objective":"recon","target":"app.dmz.acme.example:443"}'
curl -s localhost:8787/v1/stats
curl -s 'localhost:8787/v1/findings?min_severity=medium'
```

### Consola (TypeScript)

```bash
deno run --allow-net web/function/console.ts stats
deno run --allow-net --allow-read web/function/console.ts engagement configs/engagement.example.json
deno run --allow-net web/function/console.ts start recon app.dmz.acme.example:443
deno run --allow-net web/function/console.ts findings high
```

## Formato del engagement (alcance)

Ver `configs/engagement.example.json`. Campos clave:

- `authorization`: referencia a las Reglas de Compromiso / contrato firmado (obligatorio).
- `not_before` / `not_after`: ventana temporal (opcional).
- `rules[]`: `pattern` (host, `*.dominio`, CIDR o IP), `allow` (true/false),
  `ports` (opcional). **Una regla `allow:false` siempre gana** — úsala para excluir
  infraestructura compartida o producción.

## Extender con nuevas herramientas

Registra un `*engine.Tool` en el `Registry`. La herramienta recibe un `ToolContext` con
los guardias; **debe** acceder a la red solo mediante `guardedDial` o `WireTools.Send`,
nunca directamente, para que el alcance y los límites se apliquen siempre.

```go
reg.Register(&engine.Tool{
    Name: "mi-check", Description: "...",
    Run: func(ctx context.Context, tc engine.ToolContext) (engine.ToolResult, error) {
        // usar tc.Scope / guardedDial, grabar en tc.Recorder, devolver assets/findings
        return engine.ToolResult{Summary: "..."}, nil
    },
})
```

## Estructura del proyecto

```
aquiles/
├── cmd/aquiles/main.go          # punto de entrada (composition root)
├── internal/
│   ├── scope/                   # guardia de autorización (núcleo de seguridad)
│   ├── control/                 # plano de control: server, manager, orchestration
│   ├── engine/                  # testing autónomo: engine, planner, worker, tools, sandbox
│   ├── assets/                  # base de datos: assets, tasks, coverage, exploration
│   └── traffic/                 # evidencia: recorder, signals, causal, guards, intercept
├── web/                         # api.ts (cliente) + function/console.ts (consola)
├── configs/engagement.example.json
└── README.md
```

## Licencia y uso responsable

Aquiles es una herramienta para profesionales de seguridad. Quien lo ejecuta es
responsable de contar con autorización por escrito para cada objetivo. El scope guard es
una barrera técnica, no un sustituto del permiso legal.
