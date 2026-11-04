"""
simulate_attack.py — Herramienta interactiva para simular ataques IoT y validar el NIDS.

Permite probar el reconocimiento en tiempo real del NIDS, disparando alertas
y recomendaciones tecnicas en el Dashboard (Monitor, Incidentes y Toasts).

Uso:
    python simulate_attack.py
"""

from __future__ import annotations

import argparse
import random
import sys
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from src.network.sniffer import AlertWriter, FlowRecord, MLPredictor

# Perfiles de ataques tipicos IoT
ATTACK_PROFILES = {
    "1": {
        "name": "Fuerza Bruta Telnet (Botnet Mirai)",
        "desc": "Intentos masivos de autenticacion con credenciales por defecto en puerto 23.",
        "port": 23,
        "protocol": 6,  # TCP
        "orig_pkts": 120,
        "resp_pkts": 3,
        "orig_bytes": 14500,
        "resp_bytes": 180,
        "duration": 4.5,
        "attacker_ip": "185.220.101.46",
    },
    "2": {
        "name": "Exploit SMB / Propagacion Ransomware (EternalBlue)",
        "desc": "Rafaga de paquetes SMB hacia el puerto 445 para ejecucion remota de codigo.",
        "port": 445,
        "protocol": 6,  # TCP
        "orig_pkts": 250,
        "resp_pkts": 12,
        "orig_bytes": 48000,
        "resp_bytes": 1200,
        "duration": 2.1,
        "attacker_ip": "103.224.182.250",
    },
    "3": {
        "name": "Ataque a PLC / Inyeccion Modbus SCADA",
        "desc": "Comandos no autorizados de lectura/escritura a controladores industriales.",
        "port": 502,
        "protocol": 6,  # TCP
        "orig_pkts": 95,
        "resp_pkts": 8,
        "orig_bytes": 8900,
        "resp_bytes": 640,
        "duration": 5.0,
        "attacker_ip": "94.102.49.190",
    },
    "4": {
        "name": "Fuerza Bruta RDP (Escritorio Remoto)",
        "desc": "Conexiones repetitivas y envio de claves a traves del puerto 3389.",
        "port": 3389,
        "protocol": 6,  # TCP
        "orig_pkts": 180,
        "resp_pkts": 15,
        "orig_bytes": 26000,
        "resp_bytes": 1500,
        "duration": 6.8,
        "attacker_ip": "198.51.100.22",
    },
    "5": {
        "name": "Broker MQTT Comprometido (Telemetria IoT)",
        "desc": "Inyeccion de mensajes y suscripcion no autorizada a topicos MQTT en puerto 1883.",
        "port": 1883,
        "protocol": 6,  # TCP
        "orig_pkts": 110,
        "resp_pkts": 5,
        "orig_bytes": 12400,
        "resp_bytes": 420,
        "duration": 3.2,
        "attacker_ip": "45.33.32.156",
    },
    "6": {
        "name": "Escaneo Masivo de Puertos IoT (Port Sweep)",
        "desc": "Sondeo rapido SYN a multiples servicios: 21, 23, 135, 1433, 3306, 5900.",
        "multi_port": [21, 23, 135, 1433, 3306, 5900],
        "protocol": 6,  # TCP
        "attacker_ip": "203.0.113.88",
    },
}

LOCAL_TARGET_IPS = [
    "192.168.1.10",
    "192.168.1.15",
    "192.168.1.25",
    "192.168.1.50",
    "192.168.1.100",
]


def send_attack_flow(
    profile: dict, predictor: MLPredictor, writer: AlertWriter, target_ip: str | None = None
) -> None:
    """Construye e inyecta un flujo de ataque en el pipeline ML."""
    dst_ip = target_ip or random.choice(LOCAL_TARGET_IPS)
    now = time.time()

    # Si es escaneo multipuerto
    if "multi_port" in profile:
        print(f"\n[*] Ejecutando: {profile['name']}")
        for port in profile["multi_port"]:
            flow = FlowRecord(
                src_ip=profile["attacker_ip"],
                dst_ip=dst_ip,
                src_port=random.randint(40000, 65000),
                dst_port=port,
                protocol=profile["protocol"],
                start_time=now - random.uniform(3.0, 8.0),
                last_seen=now,
                orig_bytes=random.randint(4500, 12000),
                resp_bytes=random.randint(0, 100),
                orig_pkts=random.randint(60, 130),
                resp_pkts=random.randint(0, 2),
            )
            label, conf, pred = predictor.predict(flow)
            rec = writer.add_flow(flow, label, conf, pred)
            sev = rec.get("severity", "normal").upper()
            print(f"    -> Puerto {port:<5} | Pred: {label:<10} | Conf: {conf*100:5.1f}% | Severidad: {sev}")
            time.sleep(0.15)
        return

    # Flujo individual
    flow = FlowRecord(
        src_ip=profile["attacker_ip"],
        dst_ip=dst_ip,
        src_port=random.randint(40000, 65000),
        dst_port=profile["port"],
        protocol=profile["protocol"],
        start_time=now - profile["duration"],
        last_seen=now,
        orig_bytes=profile["orig_bytes"],
        resp_bytes=profile["resp_bytes"],
        orig_pkts=profile["orig_pkts"],
        resp_pkts=profile["resp_pkts"],
    )

    label, conf, pred = predictor.predict(flow)
    record = writer.add_flow(flow, label, conf, pred)
    severity = record.get("severity", "normal").upper()

    print(f"\n[*] Ataque inyectado exitosamente:")
    print(f"    - Tipo:       {profile['name']}")
    print(f"    - Flujo:      {flow.src_ip} -> {flow.dst_ip}:{flow.dst_port}")
    print(f"    - Modelo ML:  {label} (Prediccion: {pred})")
    print(f"    - Confianza:  {conf * 100:.2f}%")
    print(f"    - Severidad:  {severity}")
    if record.get("recommendation"):
        print(f"    - Mitigacion: {record['recommendation'][:85]}...")


def interactive_menu(predictor: MLPredictor, writer: AlertWriter) -> None:
    """Menu interactivo en consola para pruebas de demostracion."""
    while True:
        print("\n" + "=" * 65)
        print("  SIMULADOR DE ATAQUES IoT — NIDS SECURITY OPERATIONS")
        print("=" * 65)
        for key, p in ATTACK_PROFILES.items():
            port_info = f"Puerto {p['port']}" if "port" in p else "Multipuerto"
            print(f"  [{key}] {p['name']} ({port_info})")
        print("  [7] Simular Rafaga Continua de Ataques (Demostracion en Vivo)")
        print("  [0] Salir")
        print("=" * 65)

        opcion = input("Selecciona una opcion (0-7): ").strip()

        if opcion == "0":
            print("\nFinalizando simulador.")
            break
        elif opcion in ATTACK_PROFILES:
            send_attack_flow(ATTACK_PROFILES[opcion], predictor, writer)
            print("\n[V] Revisa tu navegador (http://localhost:8000) para ver la alerta.")
        elif opcion == "7":
            try:
                count = int(input("Cuantos eventos deseas simular? [ej. 10]: ").strip() or "10")
            except ValueError:
                count = 10
            print(f"\n[*] Iniciando rafaga de {count} eventos...")
            for i in range(1, count + 1):
                choice_key = random.choice(list(ATTACK_PROFILES.keys()))
                print(f"\n({i}/{count})", end=" ")
                send_attack_flow(ATTACK_PROFILES[choice_key], predictor, writer)
                time.sleep(1.2)
            print("\n[V] Rafaga completada. Revisa el Dashboard.")
        else:
            print("\nOpcion invalida. Intenta nuevamente.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulador de Ataques para NIDS")
    parser.add_argument(
        "--attack", "-a", type=str, choices=list(ATTACK_PROFILES.keys()), help="ID del ataque a ejecutar (1-6)"
    )
    parser.add_argument("--target", "-t", type=str, default=None, help="IP de destino local")
    args = parser.parse_args()

    print("[*] Inicializando motor de inferencia ML y base de datos...")
    predictor = MLPredictor()
    writer = AlertWriter()

    if not predictor.is_loaded:
        print("[!] Error: No se encontro el modelo entrenado en models/model_rf.joblib.")
        print("    Ejecuta primero: python train.py")
        sys.exit(1)

    print("[*] Modelo Random Forest cargado correctamente.")

    if args.attack:
        send_attack_flow(ATTACK_PROFILES[args.attack], predictor, writer, args.target)
    else:
        interactive_menu(predictor, writer)


if __name__ == "__main__":
    main()
