# Diagramas de Clases de la Arquitectura NIDS para IoT

Este documento contiene la especificación y modelado formal de clases en notación **UML (Unified Modeling Language)** para cada uno de los módulos y subsistemas que integran el **Sistema Inteligente de Detección de Intrusiones para Redes IoT (NIDS)**. Cada diagrama describe los atributos, métodos, tipos de datos, modificadores de visibilidad (`+` público, `-` privado, `#` protegido) y las relaciones estructurales (herencia, composición, agregación, asociación y dependencia), siguiendo los estándares de diseño de software para la sustentación del proyecto de grado.

---

## 1. Módulo de Captura e Inspección de Tráfico de Red (`src.network.sniffer`)

El subsistema de red es el encargado de interceptar paquetes crudos en tiempo real, agruparlos en flujos bidireccionales normalizados (*5-tuple NetFlow*), calcular métricas estadísticas acumuladas de volumen y duración, y derivar los registros para clasificación y persistencia.

```mermaid
classDiagram
    direction TB

    class FlowKey {
        +String ip_lower
        +String ip_upper
        +int port_lower
        +int port_upper
        +int protocol
        +from_packet_fields(src_ip: String, dst_ip: String, src_port: int, dst_port: int, proto: int)$ FlowKey
    }

    class FlowRecord {
        +String src_ip
        +String dst_ip
        +int src_port
        +int dst_port
        +int protocol
        +float start_time
        +float last_seen
        +int orig_bytes
        +int resp_bytes
        +int orig_pkts
        +int resp_pkts
        +duration float
        +update(pkt_len: int, is_forward: boolean, timestamp: float) void
        +to_feature_vector() List~float~
        +to_dict() Dict
    }

    class FlowAggregator {
        -Dict~FlowKey, FlowRecord~ _flows
        -Lock _lock
        -float _flow_timeout
        -int _total_packets
        +total_packets int
        +active_flow_count int
        +process_packet(packet: Any) void
        +flush_expired() List~FlowRecord~
        +flush_all() List~FlowRecord~
    }

    class MLPredictor {
        +Pipeline pipeline
        +Dict~int, String~ classes
        -boolean _loaded
        +is_loaded boolean
        -load_model(path: Path) void
        +predict(flow: FlowRecord) Tuple~String, float, int~
        +predict_async(flow: FlowRecord) Tuple~String, float, int~
    }

    class AlertWriter {
        -Path _path
        -int _max_records
        -Lock _lock
        -List~Dict~ _records
        -int _next_id
        -int _threat_seq
        -load_existing() void
        +add_flow(flow: FlowRecord, label: String, confidence: float, prediction: int) Dict
        -save_to_db(record: Dict) void
        +get_incident(incident_id: int) Dict
        +get_incidents(page: int, size: int) Tuple~List~Dict~, int~
        +get_latest_threats(count: int) List~Dict~
        -classify_severity(confidence: float, dst_port: int)$ String
    }

    FlowAggregator *-- FlowKey : gestiona como clave de hash
    FlowAggregator *-- FlowRecord : almacena y acumula flujos
    FlowRecord ..> FlowKey : mapeado bidireccionalmente
    MLPredictor ..> FlowRecord : consume to_feature_vector()
    AlertWriter ..> FlowRecord : serializa y registra
    AlertWriter ..> MLPredictor : recibe etiqueta y confianza
```

### Descripción de Componentes y Patrones
* **`FlowKey` (Value Object / NamedTuple):** Garantiza que los paquetes $A \to B$ y $B \to A$ converjan en la misma clave única mediante ordenamiento léxico de IPs y puertos.
* **`FlowRecord` (Entity):** Mantiene el estado en memoria de la conversación bidireccional, acumulando bytes y paquetes en sentido directo e inverso, calculando la duración exacta con precisión de milisegundos.
* **`FlowAggregator` (Manager / Registry):** Aplica sincronización concurrente multihilo (`threading.Lock`) para proteger la tabla de flujos activos y desalojar flujos inactivos tras alcanzar `flow_timeout`.
* **`AlertWriter` (Observer / Repository Adapter):** Desacopla la persistencia en disco y base de datos, garantizando contadores monotónicos crecientes para el streaming en vivo hacia WebSockets.

---

## 2. Módulo de Machine Learning y Pipeline de Inferencia (`src.ml_engine.trainer`)

Este subsistema implementa el preprocesamiento de características de red, normalización matemática, imputación de valores anómalos y clasificación mediante ensamble de bosques aleatorios (*Random Forest*).

```mermaid
classDiagram
    direction TB

    class BaseEstimator {
        <<scikit-learn>>
    }

    class TransformerMixin {
        <<scikit-learn>>
    }

    class InfinityReplacer {
        +ndarray medians_
        +fit(X: ndarray, y: Any) InfinityReplacer
        +transform(X: ndarray) ndarray
    }

    class NaNImputer {
        +ndarray medians_
        +fit(X: ndarray, y: Any) NaNImputer
        +transform(X: ndarray) ndarray
    }

    class FeatureScaler {
        +StandardScaler scaler
        +fit(X: ndarray, y: Any) FeatureScaler
        +transform(X: ndarray) ndarray
    }

    class RandomForestClassifier {
        <<scikit-learn>>
        +int n_estimators
        +int max_depth
        +String class_weight
        +fit(X: ndarray, y: ndarray) void
        +predict(X: ndarray) ndarray
        +predict_proba(X: ndarray) ndarray
    }

    class MLPipelineBundle {
        +Pipeline pipeline
        +Dict metrics
        +String trained_at
        +List~String~ feature_names
        +build_pipeline(n_estimators: int, max_depth: int, random_state: int)$ Pipeline
        +train_model(dataset_path: Path, output_path: Path)$ Dict
        +export_model(pipeline: Pipeline, metrics: Dict, output_path: Path)$ void
        +load_model(path: Path)$ Dict
        +predict_flow(pipeline: Pipeline, features: List~float~)$ Tuple~int, float~
    }

    BaseEstimator <|-- InfinityReplacer : hereda
    TransformerMixin <|-- InfinityReplacer : hereda
    BaseEstimator <|-- NaNImputer : hereda
    TransformerMixin <|-- NaNImputer : hereda
    BaseEstimator <|-- FeatureScaler : hereda
    TransformerMixin <|-- FeatureScaler : hereda

    MLPipelineBundle *-- InfinityReplacer : paso 1 (reemplazo inf)
    MLPipelineBundle *-- NaNImputer : paso 2 (imputacion nan)
    MLPipelineBundle *-- FeatureScaler : paso 3 (escalado z-score)
    MLPipelineBundle *-- RandomForestClassifier : paso 4 (clasificador)
```

### Especificación del Vector de Características
El modelo clasifica vectores matemáticos $X \in \mathbb{R}^{9}$ extraídos de cada `FlowRecord`:
1. `orig_bytes`: Bytes enviados por el host origen.
2. `resp_bytes`: Bytes respondidos por el host destino.
3. `orig_pkts`: Paquetes enviados por el emisor.
4. `resp_pkts`: Paquetes respondidos por el receptor.
5. `duration`: Duración total del flujo en segundos.
6. `total_bytes`: Volumen total de transferencia (`orig_bytes + resp_bytes`).
7. `total_pkts`: Conteo total de paquetes (`orig_pkts + resp_pkts`).
8. `bytes_per_second`: Tasa de transmisión ($\frac{\text{total\_bytes}}{\text{duration}}$).
9. `pkts_per_second`: Tasa de frecuencia de paquetes ($\frac{\text{total\_pkts}}{\text{duration}}$).

---

## 3. Módulo de Persistencia y Capa de Base de Datos (`src.api.database`)

El subsistema de persistencia implementa el patrón **Repository** con una arquitectura de conmutación por error (*failover*) de alta disponibilidad: PostgreSQL como motor primario empresarial y SQLite como motor de respaldo local con tolerancia a desconexiones.

```mermaid
classDiagram
    direction TB

    class DatabaseRepository {
        <<interface>>
        +create_user(username: String, email: String, password_hash: String, full_name: String, role: String) int
        +get_user_by_username(username: String) Dict
        +get_user_by_email(email: String) Dict
        +get_user_by_id(user_id: int) Dict
        +update_last_login(user_id: int) void
        +get_all_users() List~Dict~
        +add_incident(record: Dict) int
        +get_incident_by_id(incident_id: int) Dict
        +get_incidents(page: int, size: int, filter_type: String, start_date: String, end_date: String) Tuple~List~Dict~, int~
        +get_all_incidents_for_export(filter_type: String, start_date: String, end_date: String) List~Dict~
        +get_latest_threats(count: int) List~Dict~
        +get_incident_stats() Dict
        +get_threat_count() int
        +add_audit_log(action: String, description: String, user_id: int, username: String, ip_address: String) void
        +get_audit_logs(page: int, size: int) Tuple~List~Dict~, int~
        +migrate_from_json(json_path: Path) int
        +close() void
    }

    class PostgresDatabase {
        -String host
        -int port
        -String user
        -String password
        -String dbname
        -Connection conn
        -Lock _lock
        -ensure_connection() void
        -create_tables() void
        +create_user(username: String, email: String, password_hash: String, full_name: String, role: String) int
        +add_incident(record: Dict) int
        +get_incident_stats() Dict
        +add_audit_log(action: String, description: String, user_id: int, username: String, ip_address: String) void
        +close() void
    }

    class SQLiteDatabase {
        -Path db_path
        -Lock _lock
        -create_tables() void
        +create_user(username: String, email: String, password_hash: String, full_name: String, role: String) int
        +add_incident(record: Dict) int
        +get_incident_stats() Dict
        +add_audit_log(action: String, description: String, user_id: int, username: String, ip_address: String) void
        +close() void
    }

    class DatabaseFactory {
        -DatabaseRepository _instance$
        -Lock _factory_lock$
        +get_database()$ DatabaseRepository
    }

    DatabaseRepository <|.. PostgresDatabase : implementa (motor primario)
    DatabaseRepository <|.. SQLiteDatabase : implementa (motor secundario fallback)
    DatabaseFactory ..> DatabaseRepository : construye e inyecta Singleton
    DatabaseFactory ..> PostgresDatabase : inicializa primario
    DatabaseFactory ..> SQLiteDatabase : inicializa respaldo si PG falla
```

### Esquema de Entidades Gestionadas
* **`users`:** Gestión de credenciales, roles de analista (`admin`, `analyst`, `viewer`), estado activo y auditoría de último ingreso.
* **`incidents`:** Repositorio central de flujos analizados con metadatos de red, clasificación ML, nivel de severidad y recomendación técnica de mitigación.
* **`audit_logs`:** Registro inmutable de eventos de seguridad (inicio/detención de sniffer, logins, escaneos Nmap, exportación de reportes).

---

## 4. Módulo de Auditoría de Red y Escaneo de Superficie IoT (`src.auditor`)

Proporciona capacidades proactivas de reconocimiento de hosts activos y escaneo de puertos de transporte sobre subredes IoT, asociando cada puerto descubierto a un catálogo de vulnerabilidades conocidas y comandos de remediación.

```mermaid
classDiagram
    direction TB

    class NmapNotAvailableError {
        <<exception>>
        +String message
    }

    class PortScanner {
        -nmap.PortScanner _scanner
        -check_nmap_available() void
        +scan_host(target: String, ports: String) Dict
        +ping_sweep(subnet: String) Dict
        +get_service_catalog()$ Dict~int, Dict~
        +classify_port_risk(port: int)$ String
    }

    class SecurityRecommender {
        <<utility>>
        +get_port_mitigation(port: int)$ String
        +get_severity_action(severity: String)$ Dict~String, String~
        +get_firewall_command(src_ip: String)$ String
    }

    class ScanRequest {
        <<Pydantic>>
        +String target
        +String ports
        +String scan_type
    }

    class ScanPortResult {
        <<Pydantic>>
        +int port
        +String protocol
        +String state
        +String service
        +String version
        +String product
    }

    class ScanHostResult {
        <<Pydantic>>
        +String ip
        +String hostname
        +String state
        +List~ScanPortResult~ open_ports
        +Dict~String, int~ risk_summary
    }

    class ScanResponse {
        <<Pydantic>>
        +String target
        +String status
        +List~ScanHostResult~ hosts
        +String error
    }

    PortScanner ..> NmapNotAvailableError : lanza si Nmap no esta instalado
    PortScanner ..> SecurityRecommender : consulta mitigacion y hardening
    ScanHostResult *-- ScanPortResult : contiene lista de puertos
    ScanResponse *-- ScanHostResult : contiene lista de hosts
    PortScanner ..> ScanResponse : genera reporte estructurado
```

### Reglas de Seguridad y Protección de Puertos
* **Puertos 443 y 433:** Clasificados explícitamente como tráfico web seguro y excluidos de ser categorizados como vectores de ataque.
* **Puertos Críticos IoT:** Detección de servicios inseguros sin cifrado (Telnet 23, Modbus 502, MQTT 1883 sin TLS, UPnP 1900, HTTP 80).

---

## 5. Módulo API REST, WebSockets y Autenticación JWT (`src.api`)

El subsistema de presentación y servicios desacopla la lógica del backend mediante FastAPI, proveyendo validación estricta de esquemas, endpoints RESTful, seguridad basada en tokens JWT y streaming bidireccional asíncrono con WebSockets.

```mermaid
classDiagram
    direction TB

    class BaseModel {
        <<pydantic>>
    }

    class StatusResponse {
        +String status
        +boolean sniffer_active
        +int total_flows
        +int total_threats
        +int total_normal
        +float uptime_seconds
        +boolean model_loaded
    }

    class IncidentResponse {
        +int id
        +String src_ip
        +String dst_ip
        +int src_port
        +int dst_port
        +int protocol
        +String proto_name
        +float duration
        +int orig_bytes
        +int resp_bytes
        +int orig_pkts
        +int resp_pkts
        +int total_bytes
        +int total_pkts
        +String timestamp
        +int prediction
        +String label
        +float confidence
        +int is_threat
        +String severity
        +String recommendation
    }

    class IncidentListResponse {
        +List~IncidentResponse~ incidents
        +int page
        +int size
        +int total
        +int total_pages
    }

    class ConnectionManager {
        +List~WebSocket~ active_connections
        +connect(websocket: WebSocket) void
        +disconnect(websocket: WebSocket) void
        +broadcast(message: String) void
    }

    class AlertWSMessage {
        +String type
        +IncidentResponse incident
    }

    class TelemetryWSMessage {
        +String type
        +boolean sniffer_active
        +int total_packets
        +int active_flows
        +int total_flows
        +int total_threats
        +int total_normal
    }

    class AuthService {
        <<utility>>
        -String SECRET_KEY$
        -String ALGORITHM$
        -int ACCESS_TOKEN_EXPIRE_HOURS$
        +hash_password(password: String)$ String
        +verify_password(plain: String, hashed: String)$ boolean
        +create_token(user_id: int, username: String, role: String)$ String
        +decode_token(token: String)$ Dict
    }

    class LoginRequest {
        +String username
        +String password
    }

    class RegisterRequest {
        +String username
        +String email
        +String password
        +String full_name
        +validate_email(v: String)$ String
        +validate_username(v: String)$ String
    }

    class AuthResponse {
        +String token
        +String token_type
        +UserPublic user
    }

    class UserPublic {
        +int id
        +String username
        +String email
        +String full_name
        +String role
        +int is_active
        +String created_at
        +String last_login
    }

    BaseModel <|-- StatusResponse
    BaseModel <|-- IncidentResponse
    BaseModel <|-- IncidentListResponse
    BaseModel <|-- AlertWSMessage
    BaseModel <|-- TelemetryWSMessage
    BaseModel <|-- LoginRequest
    BaseModel <|-- RegisterRequest
    BaseModel <|-- AuthResponse
    BaseModel <|-- UserPublic

    IncidentListResponse *-- IncidentResponse : pagina de incidentes
    AlertWSMessage *-- IncidentResponse : payload de alerta
    AuthResponse *-- UserPublic : usuario autenticado
    ConnectionManager ..> AlertWSMessage : transmite a clientes
    ConnectionManager ..> TelemetryWSMessage : transmite a clientes
```

---

## 6. Módulo de Configuración Global del Sistema (`config`)

Centraliza todos los parámetros operativos del sistema en un objeto inmutable de configuración desacoplado del entorno, permitiendo inyección mediante variables de entorno (`.env`) o valores por defecto empresariales.

```mermaid
classDiagram
    direction TB

    class PathsConfig {
        +Path base
        +Path data_raw
        +Path data_processed
        +Path models
        +Path trained_model
        +Path alerts_json
        +Path db_sqlite
        +ensure_dirs() void
    }

    class MLConfig {
        +float test_size
        +int random_state
        +int n_estimators
        +int max_depth
        +String class_weight
        +List~String~ feature_columns
    }

    class SnifferConfig {
        +String interface
        +float flow_timeout
        +float flush_interval
        +String bpf_filter
        +boolean promiscuous
    }

    class AuditorConfig {
        +String target_ports
        +int scan_timeout
        +String nmap_args
        +Dict~int, Dict~ service_catalog
    }

    class APIConfig {
        +String host
        +int port
        +Tuple~String~ cors_origins
        +float ws_broadcast_interval
    }

    class DatabaseConfig {
        +String engine
        +String host
        +int port
        +String user
        +String password
        +String dbname
    }

    class Settings {
        +PathsConfig paths
        +MLConfig ml
        +SnifferConfig sniffer
        +AuditorConfig auditor
        +APIConfig api
        +DatabaseConfig database
    }

    Settings *-- PathsConfig : compone
    Settings *-- MLConfig : compone
    Settings *-- SnifferConfig : compone
    Settings *-- AuditorConfig : compone
    Settings *-- APIConfig : compone
    Settings *-- DatabaseConfig : compone
```

---

## 7. Diagrama de Clases Integral de Toda la Arquitectura

El siguiente diagrama unifica la totalidad del sistema NIDS para IoT, mostrando la interacción completa entre la capa de red, el pipeline de Machine Learning, la capa de persistencia en PostgreSQL, los servicios de auditoría y los controladores web en tiempo real:

```mermaid
classDiagram
    direction TB

    %% Configuracion
    class Settings {
        +PathsConfig paths
        +MLConfig ml
        +SnifferConfig sniffer
        +AuditorConfig auditor
        +APIConfig api
        +DatabaseConfig database
    }

    %% Red y Captura
    class FlowAggregator {
        -Dict~FlowKey, FlowRecord~ _flows
        +process_packet(packet) void
        +flush_expired() List~FlowRecord~
    }
    class FlowRecord {
        +String src_ip
        +String dst_ip
        +int dst_port
        +to_feature_vector() List~float~
    }

    %% Inteligencia Artificial
    class MLPredictor {
        +Pipeline pipeline
        +predict(flow: FlowRecord) Tuple~String, float, int~
    }
    class MLPipelineBundle {
        +InfinityReplacer step1
        +NaNImputer step2
        +FeatureScaler step3
        +RandomForestClassifier step4
    }

    %% Persistencia
    class DatabaseRepository {
        <<interface>>
        +add_incident(record: Dict) int
        +get_incidents(page, size, filter) Tuple
        +get_incident_stats() Dict
        +add_audit_log(action, desc) void
    }
    class PostgresDatabase {
        -Connection conn
        +add_incident(record: Dict) int
        +get_incident_stats() Dict
    }
    class SQLiteDatabase {
        -Path db_path
        +add_incident(record: Dict) int
        +get_incident_stats() Dict
    }

    %% Auditoria
    class PortScanner {
        +scan_host(target, ports) Dict
        +classify_port_risk(port) String
    }
    class SecurityRecommender {
        +get_port_mitigation(port) String
    }

    %% Capa API y Presentacion
    class AlertWriter {
        +add_flow(flow, label, conf, pred) Dict
    }
    class ConnectionManager {
        +active_connections List
        +broadcast(message: String) void
    }
    class AuthService {
        +create_token(user_id, username, role) String
        +verify_password(plain, hashed) boolean
    }
    class FastAPIControllers {
        <<REST / WebSockets>>
        +get_status() StatusResponse
        +get_incidents() IncidentListResponse
        +export_incidents() FileResponse
        +run_scan() ScanResponse
        +start_sniffer() SnifferCommandResponse
        +websocket_alerts(ws: WebSocket) void
        +websocket_telemetry(ws: WebSocket) void
    }

    %% Relaciones Arquitectonicas
    FlowAggregator *-- FlowRecord : genera y gestiona
    FlowAggregator ..> Settings : consulta timeouts
    MLPredictor *-- MLPipelineBundle : ejecuta inferencia
    MLPredictor ..> FlowRecord : clasifica
    AlertWriter ..> MLPredictor : recibe diagnostico
    AlertWriter ..> FlowRecord : empaqueta incidente
    AlertWriter --> DatabaseRepository : persiste incidente
    DatabaseRepository <|.. PostgresDatabase : implementa (primario)
    DatabaseRepository <|.. SQLiteDatabase : implementa (fallback)
    FastAPIControllers --> DatabaseRepository : consulta datos
    FastAPIControllers --> ConnectionManager : difunde alertas y telemetria
    FastAPIControllers --> PortScanner : ejecuta escaneo bajo demanda
    PortScanner ..> SecurityRecommender : enriquece diagnostico
    FastAPIControllers ..> AuthService : autentica analistas
    FastAPIControllers ..> FlowAggregator : monitorea conteo
```

---

## 8. Resumen de Patrones de Diseño Implementados

| Patrón de Diseño | Componente Aplicado | Justificación Arquitectónica |
| :--- | :--- | :--- |
| **Repository Pattern** | `DatabaseRepository`, `PostgresDatabase`, `SQLiteDatabase` | Aísla la lógica de negocio y las consultas SQL de los controladores web, permitiendo cambiar de motor sin alterar la API. |
| **Abstract Factory / Fallback** | `DatabaseFactory.get_database()` | Garantiza alta disponibilidad: si el servicio PostgreSQL se detiene, conmuta automáticamente a SQLite sin interrumpir la captura. |
| **Pipeline Pattern** | `InfinityReplacer` $\to$ `NaNImputer` $\to$ `FeatureScaler` $\to$ `RandomForest` | Encapsula secuencialmente el procesamiento de datos numéricos asegurando que los mismos pasos aplicados en el entrenamiento se ejecuten idénticamente en producción. |
| **Observer / Pub-Sub** | `ConnectionManager`, WebSockets `/ws/alerts`, `/ws/telemetry` | Notifica a todos los clientes web conectados de manera instantánea tan pronto el clasificador detecta una amenaza, sin necesidad de recargar la página (*polling*). |
| **Value Object** | `FlowKey` (`NamedTuple`) | Modela la identidad inmutable del flujo 5-tuple, permitiendo usarla directamente como clave de diccionarios en tablas hash con complejidad $O(1)$. |
| **Singleton / Dependency Injection** | `Settings`, `get_database()`, `get_predictor()`, `get_writer()` | Evita recargas redundantes del modelo de Machine Learning en memoria y reutiliza conexiones a la base de datos de manera eficiente. |

