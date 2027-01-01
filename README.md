# secure-ssh v2.0

![Bash](https://img.shields.io/badge/Bash-4.0%2B-4EAA25?logo=gnubash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-VPS_Hardening-FCC624?logo=linux&logoColor=black)
![CIS](https://img.shields.io/badge/Baseline-CIS_Benchmarks-0284C7)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

Herramienta en Bash para **auditoría de seguridad en solo lectura** y **hardening interactivo seguro** de servidores VPS Linux (Debian/Ubuntu, RHEL/Rocky/AlmaLinux, Arch y openSUSE).

Combina una **evaluación automática con puntuación (0–100)** sobre SSH, firewall, exposición de red, prevención de intrusiones, parches automáticos, `sysctl` y permisos críticos, con un **asistente de bastionado con validación `sshd -t` y rollback automático**.

![secure-ssh audit demo](assets/demo.svg)

---

## Características principales

| Módulo | Qué comprueba o configura |
| :--- | :--- |
| **Auditoría VPS (`--audit`)** | Ejecución no destructiva con salida `[PASS] / [WARN] / [FAIL]`, recomendaciones de remediación y puntuación global (0–100). Exportable a informe (`--report`). |
| **SSH Drop-in Seguro** | Genera `/etc/ssh/sshd_config.d/99-hardening.conf` (puerto personalizado, `PermitRootLogin no`, solo claves Ed25519, `KbdInteractiveAuthentication no`, `MaxAuthTries 3`, `ClientAliveInterval`, `AllowUsers`). Valida con `sshd -t` antes de aplicar. |
| **Firewall & Superficie de Red** | Detecta y audita `ufw`, `firewalld` y `nftables`; lista puertos TCP/UDP escuchando fuera de loopback (`ss -tulnH`). |
| **Prevención de Intrusiones** | Audita `fail2ban` / `crowdsec` y permite desplegar un *jail* SSH endurecido en `/etc/fail2ban/jail.d/sshd-hardening.local`. |
| **Actualizaciones de Seguridad** | Verifica e instala `unattended-upgrades` (Debian/Ubuntu) o detecta `dnf-automatic` (RHEL). |
| **Baseline Kernel / Red (`sysctl`)** | Audita y aplica drop-in `/etc/sysctl.d/99-vps-hardening.conf` (`rp_filter`, `tcp_syncookies`, `accept_redirects`, `randomize_va_space`, `protected_hardlinks`/`symlinks`). |
| **Cuentas y Permisos Críticos** | Detecta múltiples cuentas con UID 0, contraseñas vacías en `/etc/shadow` y permisos anómalos en `/etc/shadow` y `sshd_config`. |
| **Rollback & Dry-Run** | Backups con *timestamp*, modo `--dry-run` sin cambios y restauración automática si no confirmas acceso en una segunda sesión. |

---

## Uso

```bash
chmod +x secure_ssh.sh

# 1. Auditoría de seguridad (solo lectura, no modifica el sistema)
sudo ./secure_ssh.sh --audit

# 2. Auditoría guardando el informe en texto plano
sudo ./secure_ssh.sh --audit --report /tmp/vps-audit.txt

# 3. Simulación del asistente de hardening (sin escribir cambios)
sudo ./secure_ssh.sh --dry-run

# 4. Hardening interactivo completo
sudo ./secure_ssh.sh
```

> **Consejo:** Ejecuta primero `--audit` para obtener una línea base del VPS y verifica siempre la nueva conexión SSH en una **segunda terminal** antes de cerrar la sesión actual.

---

## Ejemplo de salida (`--audit`)

```text
=== 1. Configuración efectiva de SSH ===
[PASS] SSH configurado en puerto no estándar (2222).
[PASS] PermitRootLogin deshabilitado (no).
[FAIL] PasswordAuthentication está habilitado (yes).
       -> Remedio: Configura autenticación por clave Ed25519 y desactiva contraseñas.

=== 2. Firewall y superficie de red expuesta ===
[PASS] Firewall UFW activo.

=== Resumen de la auditoría ===
PASS: 18 | WARN: 3 | FAIL: 1 | INFO: 1
Puntuación estimada: 88/100 (BUENO)
```

---

## Licencia

Distribuido bajo licencia [MIT](LICENSE).
