---
title: "Agentes con JAAK Rig"
lang: es
---

# Agentes con JAAK Rig

**Manual de uso · Rig 0.47.2**

Las instrucciones parten de la raíz del repositorio. El ejemplo de alertas usa capturas ficticias. El laboratorio de programación utiliza un modelo simulado. Ninguno requiere un servicio externo.

## 1. Elige el trabajo

Una misma entrada puede servir para medir un problema o decidir si merece revisión. Elige primero qué debe devolver el agente. Después selecciona sus datos, permisos y modelo.

| Necesito | Punto de partida | Resultado | Estado |
|---|---|---|---|
| Vigilar reinicios | `observer` | Métricas y estado | Probado con datos locales |
| Clasificar una alerta | `triage` | Veredicto y recomendación local | Probado con datos locales |
| Vigilar otra combinación de métricas | Copia de `observer` | Informe a medida | Probado sin recompilar |
| Revisar un cambio Rust | `labs/review` | Hallazgo estructurado | Turno de Rig, respuesta simulada |
| Proponer código, pruebas o documentación | Aplicación propia sobre el runtime | Propuesta revisable | Requiere adaptador y modelo |
| Ejecutar una tarea efímera | `agent-once` | JSON persistente y salida estándar | Probado en Mac arm64. Job pendiente |

## 2. Primera ejecución

Necesitas un entorno Unix con Rust instalado y las dependencias de Cargo en caché para trabajar sin conexión. Las órdenes usan el directorio de compilación predeterminado. Usa la misma terminal para las secciones 2 a 5.

```sh
cargo build --locked --offline --bin agent-demo
KIT="$PWD"
LAB=$(mktemp -d)
BIN="$KIT/target/debug/agent-demo"
IN="$KIT/examples/fixtures"
for PERFIL in observer triage; do
  "$BIN" run --profile "$KIT/examples/$PERFIL" \
    --input "$IN/alert.json" --snapshot "$IN/observations.json" \
    --journal "$LAB/$PERFIL.jsonl"
done
```

Se procesa una alerta ficticia `Demo`, nivel `warning`, en el espacio `demo`. La captura contiene dos reinicios en 900 segundos. Puedes abrir [la alerta](../examples/fixtures/alert.json) y [las observaciones](../examples/fixtures/observations.json).

| Perfil | Campos que conviene mirar | Significado |
|---|---|---|
| Observador | `report.finding = attention`, `metrics[0].value = 2` | Encontró dos reinicios. No crea una recomendación. |
| Triaje | `verdict = important`, `handoff = queued_local` | Registró una recomendación para un decisor separado. |

Consulta la bandeja y conserva la ruta de trabajo para inspeccionar los diarios.

```sh
"$BIN" inbox --journal "$LAB/triage.jsonl"
printf '%s\n' "$LAB"
```

Repite el comando `run` del mismo perfil y diario dentro de cinco minutos. La misma alerta devuelve `deduplicated`. Cambiar el perfil, el backend o la configuración requiere un diario nuevo. Conserva los anteriores hasta reconciliar los pendientes.

## 3. Asigna una tarea

### Qué cambia en cada fichero

| Fichero o carpeta | Qué controla | Ejemplo |
|---|---|---|
| `SOUL.md` | Identidad y forma de responder | «Eres un observador de disponibilidad». |
| `AGENTS.md` | Procedimiento y encabezado de la tarea | Observar reinicios o clasificar alertas. |
| `profile.json` | Identidad, versión, hashes, permisos, conectores y límites | Dos consultas de lectura como máximo. |
| `notes/`, `obsidian/`, `context/` | Antecedentes Markdown del perfil | Datos ficticios sobre el servicio Demo. |
| `--input` | Caso concreto | Un mensaje de Alertmanager o Grafana. |
| `--snapshot` | Evidencia disponible para esta ejecución | Respuestas locales indexadas por consulta exacta. |
| `--journal` | Historial, reanudación y bandeja | Un archivo fuera del perfil por configuración. |

En el ejemplo, la primera línea de `AGENTS.md` debe empezar en la primera columna. Copia **una** de estas líneas, seguida del procedimiento en texto.

```text
<!-- agent {"task":"observe","metrics":["restarts","not_ready"]} -->
```

```text
<!-- agent {"task":"triage","review_warnings":true} -->
```

La opción `review_warnings` eleva a revisión las advertencias activas que, de otro modo, se descartarían. Las alertas críticas se mantienen como importantes. El selector reconoce `observe` y `triage`. Un encabezado `task: coding` es inválido en este ejecutable. Las reglas locales solo interpretan las opciones programadas.

### Crea un observador de disponibilidad

Este ejercicio clona un perfil en un espacio temporal y cambia su tarea y presupuesto. La copia conserva sus propios directorios de notas. Revisa los documentos antes de recalcular los hashes. Un hash detecta cambios frente al manifiesto de confianza y no demuestra quién lo autorizó.

```sh
NUEVO="$LAB/mi-observador"
cp -R "$KIT/examples/observer" "$NUEVO"
cat > "$NUEVO/AGENTS.md" <<'DOC'
<!-- agent {"task":"observe","metrics":["restarts","not_ready"]} -->
Informa de reinicios y de contenedores no preparados.
Si falta una medición, indica que la evidencia es incompleta.
DOC
printf '%s\n' 'Eres un observador de disponibilidad. Solo informas.' > "$NUEVO/SOUL.md"
python3 - "$NUEVO" <<'PY'
from pathlib import Path
import hashlib, json, sys
p = Path(sys.argv[1])
f = p / "profile.json"
cfg = json.loads(f.read_text())
cfg["id"] = "mi-observador"
cfg["profile_version"] = "1.0.0"
cfg["identity"] = dict(agent_id="obs-01", owner="demo", purpose="Disponibilidad")
cfg["connectors"] = ["prometheus_query"]
cfg["tools"] = [dict(name="prometheus_query", access="read", max_calls=2)]
for k in ["soul", "instructions"]:
    doc = (p / cfg[k]["path"]).read_bytes()
    cfg[k]["sha256"] = hashlib.sha256(doc).hexdigest()
f.write_text(json.dumps(cfg, indent=2) + "\n")
PY
"$BIN" run --profile "$NUEVO" --input "$IN/alert.json" \
  --snapshot "$IN/observations.json" --journal "$LAB/nuevo.jsonl"
```

**Resultado comprobado.** `restarts` vale 2. La captura carece de `not_ready`, que queda en `skipped` con valor `null`. El informe devuelve `incomplete`. Una medición ausente nunca se interpreta como cero. En un perfil real sustituye también las notas heredadas por las del nuevo agente.

## 4. Monitorización y triaje

### Selecciona las fuentes

| Conector | Métricas admitidas |
|---|---|
| `prometheus_query` | `still_firing`, `restarts`, `not_ready`, `edge_5xx`, `edge_volume` |
| `loki_query` | `log_volume`, `log_errors` |
| `tempo_search` | `error_traces` |

Para observar reinicios y errores de registro, pide `["restarts","log_errors"]` en la tarea. Sustituye estos dos campos del manifiesto y prepara evidencia para las dos consultas.

```json
{
  "connectors": ["prometheus_query", "loki_query"],
  "tools": [
    {"name": "prometheus_query", "access": "read", "max_calls": 1},
    {"name": "loki_query", "access": "read", "max_calls": 1}
  ]
}
```

Cada lectura exige un conector habilitado, una herramienta permitida y presupuesto restante por alerta. Una instrucción o una nota no concede acceso. Con `tools: []` se deniegan las lecturas. Mantén `grants_permissions: false` y `fail_closed_audit: true`. La CLI carga un archivo local al arrancar. Para consultar sistemas vivos faltan un transporte GET autorizado, límites de tiempo y validación de las consultas en su entorno.

### Interpreta la respuesta

- **Observación.** `observed` indica mediciones disponibles sin una señal de atención según las reglas. `attention` marca señales positivas, por ejemplo reinicios. `incomplete` indica que falta alguna medición solicitada.
- **Triaje.** `important` y `needs_review` dejan una recomendación local. `not_important` conserva la decisión en el diario. Consulta `reasons`, la evidencia y los permisos efectivos antes de decidir.
- **Entrega.** `queued_local` confirma persistencia en la bandeja. Para entregar a un tercero haría falta un consumidor que deduplique por identificador. El agente no reinicia servicios ni envía avisos.
- **Memoria.** Se busca por nombre de alerta. Los fragmentos enmascarados se usan como contexto local no fiable. La prueba de protocolo omite esos fragmentos. No incluyas credenciales ni información personal en los documentos, las etiquetas o el caso.

### Elegir entre receptor y ejecución única

Usa `run` cuando quien invoca el agente ya tiene un archivo de entrada. Usa `serve` únicamente para ensayos autorizados de recepción en `127.0.0.1`. Requiere `RIG_DEMO_TEST_BEARER` preexistente, acepta `POST /alerts` y puede limitar el número de conexiones con `--limit`. El entorno debe permitir escuchar en la interfaz local. Un Job usa `run` y termina.

## 5. Elegir el LLM

### Reglas sin red

El ejemplo usa Rig 0.47.2 y un transporte determinista. No realiza inferencia neuronal. El ejecutable carece de opciones `--backend` y `--model`. La característica opcional `proxy` prueba el protocolo con un cliente grabador y un dominio inválido. El esquema de perfiles rechaza campos desconocidos como `model`.

### Modelo proporcionado por la aplicación

El consumidor de la biblioteca elige un modelo de completado compatible con Rig. Lo construye en código de confianza y pasa el objeto como último argumento. Este fragmento explica la interfaz. El ejemplo compilable está en [src/main.rs](../labs/review/src/main.rs).

```rust
let raw = jaak_rig_runtime::run_turn(
    journal.clone(), "review-demo", &profile.profile.soul.sha256,
    &system, task.to_string(), model,
)?;
let answer: Review = serde_json::from_str(&raw)?;
```

La firma del modelo es `rig_core::DynModel<rig_core::operation::Completion>`. En [el ejemplo](../labs/review/src/main.rs), busca `MockCompletionModel`. Para usar un LLM real, la aplicación debe construir el cliente autorizado del proveedor, seleccionar un identificador aprobado y convertir su modelo con `.erase()`. Actualiza también el origen de auditoría y el indicador de simulación. No guardes secretos en perfiles. Para permitir un alias por configuración habría que implementar y validar una lista cerrada en el consumidor. Esa opción aún no existe en el ejemplo.

El runtime admite un turno, controla el orden de auditoría y rechaza respuestas de más de 8.192 bytes. El consumidor valida el contenido y registra el resultado aceptado. Invócalo desde un hilo sin un runtime Tokio activo.

## 6. Programación, pruebas y documentación

### Revisa un cambio de código

El ejemplo de programación vive en su propia carpeta y utiliza el runtime común directamente. Abre [el diff ficticio](../labs/review/cambio.diff), [la identidad](../labs/review/perfil/SOUL.md) y [la tarea](../labs/review/perfil/AGENTS.md). El cambio sustituye una división comprobada por una división directa. El revisor espera un código de hallazgo y no tiene acceso al repositorio ni al intérprete de comandos.

Necesitas Rust con las dependencias en caché. Ejecuta el ejemplo desde su propio directorio para que encuentre `perfil/`. Las variables `KIT` y `LAB` proceden de la sección 2.

```sh
(
  cd "$KIT/labs/review"
  CARGO_TARGET_DIR="$LAB/review-build" cargo run --offline --locked \
    -- "$LAB/revision.jsonl"
)
```

```json
{"review":{"finding":"division_by_zero"},"simulated":true}
```

**Qué demuestra.** Se ejecutaron la carga del perfil, los hooks de Rig, la validación de la respuesta y la escritura del diario. El doble de prueba devuelve un hallazgo prefijado. Aunque cambies el diff, responderá lo mismo. No demuestra que un LLM haya detectado el defecto. El diff se incorpora al compilar con `include_str!`. Usa un diario nuevo en cada ejecución.

### Otras tareas que puedes diseñar

| Objetivo | Entrada acotada | Instrucción sugerida | Qué comprobar |
|---|---|---|---|
| Proponer una corrección | Función y prueba fallida, ambas ficticias | «Devuelve un parche mínimo y una prueba para divisor cero». | El parche aplica en una copia aislada. Las pruebas pendientes se ejecutan en un entorno autorizado. |
| Generar pruebas | Firma y comportamiento esperado | «Escribe tres casos para cero, negativo y límite superior». | Los casos compilan y detectan el error previsto. |
| Redactar documentación | Interfaz pública y ejemplos aprobados | «Entrega un ejemplo mínimo y dos posibles errores de uso». | Cada opción existe en el código. |
| Resumir un incidente | Eventos saneados y ordenados | «Separa hechos, hipótesis y evidencia ausente». | Cada hecho remite a una observación. |

Estos flujos requieren un consumidor con un contrato de entrada y salida propio. Para convertir el laboratorio en un revisor real, sustituye el doble por un modelo aprobado, limita el tamaño de entrada y valida el resultado contra un esquema. Mantén la propuesta y la aplicación de cambios en procesos separados. Agregar `git_write`, `shell` o `restart` al JSON no instala una herramienta.

## 7. Una tarea, una respuesta y salida

### Ejecuta el lanzador

Para probarlo desde las fuentes en el mismo equipo, reutiliza el ejecutable compilado en la sección 2. El lanzador acepta los perfiles incluidos en la demostración y no deja un servicio escuchando.

```sh
rustc --edition=2021 -O job/once.rs -o "$LAB/agent-once"
mkdir -p "$LAB/salidas"
JOB_ID=demo-01 PROFILE=triage \
  "$LAB/agent-once" "$BIN" examples examples/fixtures "$LAB/salidas"
cat "$LAB/salidas/demo-01/response.json"
"$BIN" inbox --journal "$LAB/salidas/demo-01/audit.jsonl"
sh job/check.sh "$BIN" "$LAB/agent-once"
```

Si usas el paquete de macOS arm64 de una release, descomprímelo y verifica `shasum -a 256 -c SHA256SUMS` desde la carpeta extraída. El paquete incluye los ejecutables locales y los perfiles sintéticos. Ejemplo desde su raíz:

```sh
OUT=$(mktemp -d)
JOB_ID=demo-01 PROFILE=observer bin/agent-once-macos-arm64 \
  bin/agent-demo-macos-arm64 examples examples/fixtures "$OUT"
```

Los binarios de laboratorio no tienen notarización de distribución. Si el sistema bloquea su ejecución, detente y consulta al responsable del equipo.

Para otro trabajo elige un identificador nuevo de hasta 63 letras minúsculas, dígitos o guiones. Si existe el directorio, el lanzador se detiene para proteger los resultados. Cada ejecución usa un diario propio. Si el mismo evento llega con dos identificadores de trabajo distintos, el lanzador **no deduplica entre Jobs**. El productor debe decidir cuándo se trata de la misma petición.

### Contrato de respuesta

1. El invocador asigna un identificador y entrega `alert.json` y `observations.json`.
2. El lanzador reserva una carpeta exclusiva y ejecuta el perfil una vez. El agente sincroniza la auditoría antes de confirmar.
3. El lanzador escribe `response.partial`, sincroniza el archivo y lo renombra a `response.json`. A continuación emite el JSON por salida estándar y termina.
4. El invocador lee `/out/<JOB_ID>/response.json` en el volumen compartido. En un fallo del proceso hijo puede aparecer `failed.txt`. Una interrupción prematura puede dejar solo el diario o un archivo parcial. Nunca interpretes el parcial como respuesta. Comprueba el estado del proceso y reconcilia el diario antes de reintentar.

La respuesta es un archivo y una línea JSON. No hay callback HTTP, publicación en una cola remota ni confirmación de lectura del consumidor.

### Docker y Kubernetes

**Plantilla local pendiente de ejecución.** Consulta [el Dockerfile](../job/Dockerfile), [el lanzador](../job/once.rs), [la entrada ficticia](../job/input.yaml) y [el Job](../job/job.yaml). La imagen prevista está basada en `scratch` y requiere dos ejecutables estáticos de Linux x86_64. La imagen no contiene credenciales, shell ni cliente de Kubernetes.

| Ajuste del Job | Efecto previsto |
|---|---|
| `completions: 1`, `parallelism: 1` | Una finalización solicitada, sin paralelismo intencional. |
| `backoffLimit: 0`, `restartPolicy: Never` | Evita reintentos automáticos deliberados tras un fallo. No garantiza ejecución exactamente una vez ante fallos de infraestructura. |
| `activeDeadlineSeconds: 120` | Limita el tiempo activo del trabajo. |
| `ttlSecondsAfterFinished: 0` | Al quedar terminado o fallido, el Job es elegible para que el controlador TTL elimine el Job y sus pods. La limpieza es asíncrona. |
| `imagePullPolicy: Never` | La imagen debe estar precargada en el nodo Linux amd64. |
| `automountServiceAccountToken: false` | El pod no necesita credenciales del API para borrarse. |

**Prerrequisitos del entorno.** Un responsable del entorno debe disponer de un clúster de pruebas con controlador TTL, imagen local `agent-once:local-amd64`, ConfigMap ficticio `agent-fictional-input` y PVC existente `agent-results` escribible por el proceso 65532. El almacenamiento debe soportar bloqueo y sincronización de archivos y directorios. La plantilla usa montajes de archivo `subPath` para mantener entradas regulares. Comprueba que el nodo admite esos montajes y que el consumidor puede leer el PVC.

El manifiesto utiliza `generateName` para obtener un nombre de trabajo nuevo. El lanzador recibe ese nombre mediante la etiqueta `batch.kubernetes.io/job-name`. El invocador debe conservar el nombre devuelto al crear el Job para encontrar la respuesta incluso si el pod ya desapareció. No dependas de recuperar los logs después de la limpieza. El PVC y el ConfigMap tienen ciclo de vida independiente. La limpieza del cómputo no borra los resultados. Define una retención separada con el propietario de los datos.

### Preparar los otros destinos

| Destino | Entrega en este paquete |
|---|---|
| macOS Apple Silicon | Dos binarios compilados y ejecutados localmente. |
| macOS Intel | Receta. Se requiere la biblioteca Rust para `x86_64-apple-darwin`. |
| Linux x86_64 | Receta. Se requiere la biblioteca Rust para `x86_64-unknown-linux-musl`. |
| Docker linux/amd64 | Dockerfile y script. No se generó un archivo de imagen. |

[El script](../job/build.sh) comprueba que las bibliotecas existen antes de compilar. No las instala. Usa el código de este repositorio y la caché de Cargo. Para macOS Intel también hace falta un SDK compatible. Para Linux se usa el enlazador `rust-lld` y se comprueba que ambos ELF sean estáticos. Son recetas para ejecutar únicamente cuando estén disponibles los requisitos.

```sh
cd "$KIT"
sh job/build.sh macos-amd64
sh job/build.sh linux-amd64
```

Para generar además una imagen y exportarla localmente en un entorno preparado con un motor Docker local compatible, indica su contexto. El ejemplo usa Colima. No realiza push. La salida del script indica dónde quedó el archivo tar. La construcción y la ejecución Linux siguen pendientes de validación.

```sh
BUILD_LOCAL_IMAGE=1 LOCAL_DOCKER_CONTEXT=colima sh job/build.sh linux-amd64
```

La imagen construida en el motor local no aparece automáticamente en otros nodos. Prueba primero una entrada ficticia, comprueba que la respuesta del volumen coincide con stdout y que el segundo intento con el mismo identificador no sobrescribe archivos. En Kubernetes verifica también que el controlador retire el Job y el pod y que la respuesta siga accesible.

## 8. Diagnóstico y auditoría

| Síntoma | Qué comprobar |
|---|---|
| `profile invalid` o hashes distintos | Revisa el contenido exacto, incluidos saltos de línea, y la versión de los dos documentos. |
| `invalid AGENTS.md task` | Usa un encabezado reconocido y una lista de métricas válidas sin repetidos. |
| `incomplete` o `skipped` | Comprueba conector, permiso, presupuesto, etiquetas y coincidencia exacta de la consulta en la captura. |
| `profile mismatch` | Recupera el perfil original para sus pendientes. Usa un diario distinto para la nueva identidad. |
| `401`, `413`, `503` en el receptor | Autenticación rechazada, entrada demasiado grande o procesamiento sin confirmación durable, respectivamente. |
| No aparece la respuesta del Job | Comprueba el nombre generado, el montaje del PVC, el estado de terminación y el diario. Una eliminación del pod no demuestra éxito. |

Si tienes `jq`, puedes visualizar solo las etapas del diario. Esta lectura no sustituye la verificación de cadena realizada por `inbox`.

```sh
jq -r '[.seq, .kind] | @tsv' "$LAB/triage.jsonl"
```

En una alerta importante busca, en orden, `rig_start`, `rig_completion`, `rig_settled`, `rig_result`, `decision`, `inbox_pending`, `completed` y `ack_ready`. Esta última marca indica que se pudo confirmar el procesamiento. No acredita la recepción por un servicio externo.

La configuración de Docker y Kubernetes es una receta para un entorno de pruebas preparado. La ejecución del lanzador se validó localmente en macOS arm64. Las otras arquitecturas y la eliminación efectiva del pod requieren verificación específica.
