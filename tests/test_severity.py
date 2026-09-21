"""
test_severity.py — Pruebas unitarias para _classify_severity().

Cubre los Cuadros N°18-19 del documento de tesis:
    - Cuadro N°18: Algoritmo de clasificación de severidad
    - Cuadro N°19: Puertos críticos y rangos de confianza
"""

import pytest

from src.network.sniffer import AlertWriter


class TestClassifySeverity:
    """Verifica el algoritmo _classify_severity(confidence, dst_port).

    Reglas del documento:
        - confidence >= 0.95 AND puerto ∈ critical → "critical"
        - confidence >= 0.90 OR  puerto ∈ critical → "high"
        - confidence >= 0.75 OR  puerto ∈ high     → "medium"
        - else → "low"

    Puertos críticos: {23, 445, 502, 3389, 5900}
    Puertos high:     {21, 135, 139, 1433, 1883, 1900, 3306}
    """

    # ── CRITICAL: confidence >= 0.95 AND puerto crítico ──

    def test_critical_telnet_high_confidence(self):
        """Puerto 23 (Telnet) + confianza 0.98 → critical."""
        assert AlertWriter._classify_severity(0.98, 23) == "critical"

    def test_critical_smb_high_confidence(self):
        """Puerto 445 (SMB) + confianza 0.95 → critical."""
        assert AlertWriter._classify_severity(0.95, 445) == "critical"

    def test_critical_modbus(self):
        """Puerto 502 (Modbus) + confianza 0.97 → critical."""
        assert AlertWriter._classify_severity(0.97, 502) == "critical"

    def test_critical_rdp(self):
        """Puerto 3389 (RDP) + confianza 0.96 → critical."""
        assert AlertWriter._classify_severity(0.96, 3389) == "critical"

    def test_critical_vnc(self):
        """Puerto 5900 (VNC) + confianza 0.99 → critical."""
        assert AlertWriter._classify_severity(0.99, 5900) == "critical"

    # ── HIGH: confidence >= 0.90 OR puerto crítico (sin alcanzar critical) ──

    def test_high_confidence_normal_port(self):
        """Confianza 0.92 + puerto 80 (no crítico) → high."""
        assert AlertWriter._classify_severity(0.92, 80) == "high"

    def test_high_critical_port_low_confidence(self):
        """Puerto 23 (Telnet/critical) + confianza 0.85 → high (por puerto)."""
        assert AlertWriter._classify_severity(0.85, 23) == "high"

    def test_high_boundary_090(self):
        """Confianza exacta 0.90 + puerto normal → high."""
        assert AlertWriter._classify_severity(0.90, 8080) == "high"

    def test_high_critical_port_with_090(self):
        """Puerto 445 + confianza 0.90 → high (no critical, requiere >=0.95)."""
        assert AlertWriter._classify_severity(0.90, 445) == "high"

    # ── MEDIUM: confidence >= 0.75 OR puerto high ──

    def test_medium_confidence_075(self):
        """Confianza 0.78 + puerto normal → medium."""
        assert AlertWriter._classify_severity(0.78, 8080) == "medium"

    def test_medium_boundary_075(self):
        """Confianza exacta 0.75 + puerto normal → medium."""
        assert AlertWriter._classify_severity(0.75, 8080) == "medium"

    def test_medium_high_port_ftp(self):
        """Puerto 21 (FTP/high) + confianza baja → medium (por puerto)."""
        assert AlertWriter._classify_severity(0.60, 21) == "medium"

    def test_medium_high_port_mqtt(self):
        """Puerto 1883 (MQTT/high) + confianza baja → medium (por puerto)."""
        assert AlertWriter._classify_severity(0.55, 1883) == "medium"

    def test_medium_high_port_upnp(self):
        """Puerto 1900 (UPnP/high) + confianza baja → medium (por puerto)."""
        assert AlertWriter._classify_severity(0.50, 1900) == "medium"

    # ── LOW: todo lo demás ──

    def test_low_confidence_and_normal_port(self):
        """Confianza 0.60 + puerto normal → low."""
        assert AlertWriter._classify_severity(0.60, 8080) == "low"

    def test_low_very_low_confidence(self):
        """Confianza 0.30 + puerto normal → low."""
        assert AlertWriter._classify_severity(0.30, 443) == "low"

    def test_low_boundary_below_075(self):
        """Confianza 0.74 + puerto normal → low."""
        assert AlertWriter._classify_severity(0.74, 8080) == "low"


class TestClassifySeverityEdgeCases:
    """Casos límite del algoritmo de severidad."""

    def test_zero_confidence(self):
        """Confianza 0.0 → low."""
        assert AlertWriter._classify_severity(0.0, 80) == "low"

    def test_max_confidence(self):
        """Confianza 1.0 + puerto normal → high."""
        assert AlertWriter._classify_severity(1.0, 80) == "high"

    def test_max_confidence_critical_port(self):
        """Confianza 1.0 + puerto crítico → critical."""
        assert AlertWriter._classify_severity(1.0, 23) == "critical"

    def test_all_critical_ports(self):
        """Todos los puertos críticos con alta confianza → critical."""
        critical_ports = [23, 445, 502, 3389, 5900]
        for port in critical_ports:
            result = AlertWriter._classify_severity(0.96, port)
            assert result == "critical", f"Puerto {port} debería ser critical, fue {result}"

    def test_all_high_ports_with_low_confidence(self):
        """Todos los puertos high con baja confianza → medium."""
        high_ports = [21, 135, 139, 1433, 1883, 1900, 3306]
        for port in high_ports:
            result = AlertWriter._classify_severity(0.50, port)
            assert result == "medium", f"Puerto {port} debería ser medium, fue {result}"
