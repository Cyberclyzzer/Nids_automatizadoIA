"""
test_flow.py — Pruebas unitarias para FlowKey, FlowRecord y FlowAggregator.

Cubre los Cuadros N°15-17 del documento de tesis:
    - Cuadro N°15: Normalización simétrica de FlowKey (A→B == B→A)
    - Cuadro N°16: Conversión a vector de 7 features
    - Cuadro N°17: Actualización de flujos y contadores
"""

import time

import pytest

from src.network.sniffer import FlowKey, FlowRecord, FlowAggregator


# ╔══════════════════════════════════════════════════════════════╗
# ║  CUADRO N°15: FlowKey Simetría                              ║
# ╚══════════════════════════════════════════════════════════════╝


class TestFlowKeySymmetry:
    """Verifica que FlowKey normaliza A→B y B→A a la misma clave."""

    def test_symmetric_different_ips(self):
        """CP-04: A→B y B→A deben producir la misma FlowKey."""
        key_ab = FlowKey.from_packet_fields("10.0.0.1", "10.0.0.2", 12345, 80, 6)
        key_ba = FlowKey.from_packet_fields("10.0.0.2", "10.0.0.1", 80, 12345, 6)
        assert key_ab == key_ba, "FlowKey no es simétrica para A→B vs B→A"

    def test_symmetric_same_ip_different_ports(self):
        """Cuando IPs son iguales, ordena por puerto."""
        key1 = FlowKey.from_packet_fields("10.0.0.1", "10.0.0.1", 443, 80, 6)
        key2 = FlowKey.from_packet_fields("10.0.0.1", "10.0.0.1", 80, 443, 6)
        assert key1 == key2

    def test_symmetric_same_ip_same_port(self):
        """Caso límite: misma IP y mismo puerto."""
        key1 = FlowKey.from_packet_fields("10.0.0.1", "10.0.0.1", 80, 80, 6)
        key2 = FlowKey.from_packet_fields("10.0.0.1", "10.0.0.1", 80, 80, 6)
        assert key1 == key2

    def test_different_protocols_produce_different_keys(self):
        """Mismo par IP/puerto pero protocolo diferente → claves distintas."""
        key_tcp = FlowKey.from_packet_fields("10.0.0.1", "10.0.0.2", 53, 12345, 6)
        key_udp = FlowKey.from_packet_fields("10.0.0.1", "10.0.0.2", 53, 12345, 17)
        assert key_tcp != key_udp

    def test_flowkey_ordering_ip_lower_is_smaller(self):
        """ip_lower siempre contiene la IP menor lexicográficamente."""
        key = FlowKey.from_packet_fields("192.168.1.100", "10.0.0.1", 8080, 80, 6)
        assert key.ip_lower == "10.0.0.1"
        assert key.ip_upper == "192.168.1.100"


# ╔══════════════════════════════════════════════════════════════╗
# ║  CUADRO N°16: FlowRecord.to_feature_vector()                ║
# ╚══════════════════════════════════════════════════════════════╝


class TestFlowRecordFeatureVector:
    """Verifica que to_feature_vector() produce exactamente 7 features."""

    def test_feature_vector_length(self):
        """El vector debe tener exactamente 7 dimensiones."""
        flow = FlowRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
            orig_bytes=100, resp_bytes=200,
            orig_pkts=5, resp_pkts=10,
        )
        vec = flow.to_feature_vector()
        assert len(vec) == 7, f"Se esperaban 7 features, se obtuvieron {len(vec)}"

    def test_feature_vector_values(self):
        """Verifica los valores individuales del vector."""
        now = time.time()
        flow = FlowRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
            start_time=now - 5.0, last_seen=now,
            orig_bytes=1000, resp_bytes=2000,
            orig_pkts=10, resp_pkts=20,
        )
        vec = flow.to_feature_vector()

        assert vec[0] == pytest.approx(5.0, abs=0.1), "duration incorrecto"
        assert vec[1] == 1000.0, "orig_bytes incorrecto"
        assert vec[2] == 2000.0, "resp_bytes incorrecto"
        assert vec[3] == 10.0, "orig_pkts incorrecto"
        assert vec[4] == 20.0, "resp_pkts incorrecto"
        assert vec[5] == 3000.0, "total_bytes (orig+resp) incorrecto"
        assert vec[6] == 30.0, "total_pkts (orig+resp) incorrecto"

    def test_feature_vector_all_floats(self):
        """Todos los elementos del vector deben ser float."""
        flow = FlowRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=0, dst_port=0, protocol=6,
        )
        vec = flow.to_feature_vector()
        for i, v in enumerate(vec):
            assert isinstance(v, float), f"Feature {i} no es float: {type(v)}"

    def test_duration_minimum(self):
        """La duración mínima debe ser 0.001 (no cero)."""
        now = time.time()
        flow = FlowRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=0, dst_port=0, protocol=6,
            start_time=now, last_seen=now,
        )
        assert flow.duration >= 0.001


# ╔══════════════════════════════════════════════════════════════╗
# ║  CUADRO N°17: FlowRecord.update()                           ║
# ╚══════════════════════════════════════════════════════════════╝


class TestFlowRecordUpdate:
    """Verifica la actualización correcta de contadores de flujo."""

    def test_forward_packet_increments_orig(self):
        """Paquete forward incrementa orig_bytes y orig_pkts."""
        flow = FlowRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
        )
        flow.update(pkt_len=500, is_forward=True, timestamp=time.time())
        assert flow.orig_bytes == 500
        assert flow.orig_pkts == 1
        assert flow.resp_bytes == 0
        assert flow.resp_pkts == 0

    def test_reverse_packet_increments_resp(self):
        """Paquete reverse incrementa resp_bytes y resp_pkts."""
        flow = FlowRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
        )
        flow.update(pkt_len=300, is_forward=False, timestamp=time.time())
        assert flow.resp_bytes == 300
        assert flow.resp_pkts == 1
        assert flow.orig_bytes == 0
        assert flow.orig_pkts == 0

    def test_multiple_updates_accumulate(self):
        """Múltiples actualizaciones acumulan correctamente."""
        flow = FlowRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
        )
        for _ in range(5):
            flow.update(100, is_forward=True, timestamp=time.time())
        for _ in range(3):
            flow.update(200, is_forward=False, timestamp=time.time())

        assert flow.orig_bytes == 500
        assert flow.orig_pkts == 5
        assert flow.resp_bytes == 600
        assert flow.resp_pkts == 3

    def test_last_seen_updates(self):
        """last_seen se actualiza con cada paquete nuevo."""
        flow = FlowRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
            start_time=1000.0, last_seen=1000.0,
        )
        flow.update(100, is_forward=True, timestamp=2000.0)
        assert flow.last_seen == 2000.0


class TestFlowAggregator:
    """Verifica el agregador de flujos thread-safe."""

    def test_flush_expired_returns_old_flows(self):
        """Flujos inactivos se extraen correctamente."""
        agg = FlowAggregator(flow_timeout=0.01)
        flow = FlowRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2",
            src_port=12345, dst_port=80, protocol=6,
            start_time=time.time() - 100, last_seen=time.time() - 100,
        )
        key = FlowKey.from_packet_fields("10.0.0.1", "10.0.0.2", 12345, 80, 6)
        agg._flows[key] = flow

        expired = agg.flush_expired()
        assert len(expired) == 1
        assert agg.active_flow_count == 0

    def test_flush_all_clears_all_flows(self):
        """flush_all() extrae y limpia todos los flujos."""
        agg = FlowAggregator()
        for i in range(5):
            key = FlowKey.from_packet_fields(f"10.0.0.{i}", "10.0.0.100", 80, 12345, 6)
            agg._flows[key] = FlowRecord(
                src_ip=f"10.0.0.{i}", dst_ip="10.0.0.100",
                src_port=80, dst_port=12345, protocol=6,
            )
        
        flows = agg.flush_all()
        assert len(flows) == 5
        assert agg.active_flow_count == 0
