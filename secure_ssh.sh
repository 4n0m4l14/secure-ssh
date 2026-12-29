#!/usr/bin/env bash
# ==============================================================================
# secure-ssh v2.0 — Auditoría de Seguridad y Hardening Interactivo para VPS Linux
# Autor: Christian Pizarro (4n0m4l14)
# Repositorio: https://github.com/4n0m4l14/secure-ssh
# Licencia: MIT
# ==============================================================================

set -uo pipefail

VERSION="2.0.0"

# Colores (desactivados automáticamente si no hay TTY o NO_COLOR está definido)
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    CYAN='\033[0;36m'
    BOLD='\033[1m'
    NC='\033[0m'
else
    RED='' GREEN='' YELLOW='' BLUE='' CYAN='' BOLD='' NC=''
fi

# Rutas de configuración
SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_DROPIN_DIR="/etc/ssh/sshd_config.d"
SSHD_DROPIN_FILE="${SSHD_DROPIN_DIR}/99-hardening.conf"
SYSCTL_DROPIN="/etc/sysctl.d/99-vps-hardening.conf"
BACKUP_DIR="/etc/ssh/backups"

# Flags globales
MODE="interactive"
DRY_RUN=false
REPORT_FILE=""
NO_BANNER=false

# Contadores de auditoría
AUDIT_PASS=0
AUDIT_WARN=0
AUDIT_FAIL=0
AUDIT_INFO=0

# Estado detectado
OS_TYPE="unknown"
OS_ID="unknown"
PKG_MANAGER=""
SSH_SERVICE="sshd"
SSH_PORT=22
TARGET_USER=""
LAST_BACKUP_FILE=""
REPORT_LINES=()

# ==============================================================================
# Utilidades de salida y logging
# ==============================================================================
emit() {
    local plain=$1
    local colored=${2:-$1}
    echo -e "$colored"
    if [[ -n "$REPORT_FILE" ]]; then
        REPORT_LINES+=("$plain")
    fi
}

log() {
    local level=$1
    local message=$2
    case "$level" in
        INFO)    emit "[INFO] $message"    "${BLUE}[INFO]${NC} $message" ;;
        SUCCESS) emit "[OK]   $message"    "${GREEN}[OK]${NC}   $message" ;;
        WARN)    emit "[WARN] $message"    "${YELLOW}[WARN]${NC} $message" ;;
        ERROR)   emit "[ERROR] $message"   "${RED}[ERROR]${NC} $message" >&2 ;;
        *)       emit "$message" "$message" ;;
    esac
}

audit_pass() {
    ((AUDIT_PASS++))
    emit "[PASS] $1" "${GREEN}[PASS]${NC} $1"
}

audit_warn() {
    ((AUDIT_WARN++))
    emit "[WARN] $1" "${YELLOW}[WARN]${NC} $1"
    if [[ -n "${2:-}" ]]; then
        emit "       -> Remedio: $2" "       ${CYAN}-> Remedio:${NC} $2"
    fi
}

audit_fail() {
    ((AUDIT_FAIL++))
    emit "[FAIL] $1" "${RED}[FAIL]${NC} $1"
    if [[ -n "${2:-}" ]]; then
        emit "       -> Remedio: $2" "       ${CYAN}-> Remedio:${NC} $2"
    fi
}

audit_info() {
    ((AUDIT_INFO++))
    emit "[INFO] $1" "${BLUE}[INFO]${NC} $1"
}

section() {
    emit "" ""
    emit "=== $1 ===" "${BOLD}${CYAN}=== $1 ===${NC}"
}

prompt_confirm() {
    local question=$1
    local default=${2:-Y}
    local prompt
    if [[ "$default" == "Y" ]]; then prompt="[Y/n]"; else prompt="[y/N]"; fi

    echo -ne "${YELLOW}${question} ${prompt} ${NC}"
    local response=""
    read -r response || true
    response="${response:-$default}"
    response="$(echo "$response" | tr '[:upper:]' '[:lower:]')"
    [[ "$response" == "y" || "$response" == "yes" || "$response" == "s" || "$response" == "si" || "$response" == "sí" ]]
}

usage() {
    cat <<EOF
${BOLD}secure-ssh v${VERSION}${NC} — Auditoría de seguridad y hardening interactivo para VPS Linux

${BOLD}USO:${NC}
  sudo ./secure_ssh.sh [OPCIONES]

${BOLD}OPCIONES:${NC}
  --audit            Ejecuta únicamente la auditoría de seguridad VPS (solo lectura, no modifica nada)
  --dry-run          Simula los pasos de hardening sin escribir cambios en el sistema
  --report <archivo> Exporta el informe de auditoría en texto plano al archivo indicado
  --no-banner        Oculta la cabecera ASCII
  -v, --version      Muestra la versión del script
  -h, --help         Muestra esta ayuda

${BOLD}EJEMPLOS:${NC}
  ./secure_ssh.sh --audit
  sudo ./secure_ssh.sh --audit --report /tmp/vps-audit.txt
  sudo ./secure_ssh.sh --dry-run
  sudo ./secure_ssh.sh
EOF
}

banner() {
    [[ "$NO_BANNER" == true ]] && return
    echo -e "${CYAN}${BOLD}"
    echo "================================================================"
    echo "   secure-ssh v${VERSION} — VPS Security Audit & SSH Hardening   "
    echo "================================================================"
    echo -e "${NC}"
}

# ==============================================================================
# Detección del entorno
# ==============================================================================
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log "ERROR" "Este modo requiere privilegios de root (ejecuta con sudo)."
        exit 1
    fi
}

detect_os() {
    if [[ -f /etc/os-release ]]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        case "$OS_ID" in
            debian|ubuntu|linuxmint|kali|pop)
                OS_TYPE="debian"
                PKG_MANAGER="apt-get"
                ;;
            centos|rhel|fedora|rocky|almalinux)
                OS_TYPE="rhel"
                if command -v dnf &>/dev/null; then PKG_MANAGER="dnf"; else PKG_MANAGER="yum"; fi
                ;;
            arch|manjaro|endeavouros)
                OS_TYPE="arch"
                PKG_MANAGER="pacman"
                ;;
            opensuse*|sles)
                OS_TYPE="suse"
                PKG_MANAGER="zypper"
                ;;
            *)
                OS_TYPE="unknown"
                ;;
        esac
    fi

    # Detectar nombre de servicio SSH (Debian/Ubuntu suele usar ssh, RHEL/Arch sshd)
    if command -v systemctl &>/dev/null; then
        if systemctl list-unit-files --type=service 2>/dev/null | grep -q '^ssh\.service'; then
            SSH_SERVICE="ssh"
        else
            SSH_SERVICE="sshd"
        fi
    fi
}

install_pkg() {
    local package=$1
    if [[ "$DRY_RUN" == true ]]; then
        log "INFO" "[DRY-RUN] Se instalaría el paquete: $package"
        return 0
    fi
    if [[ -z "$PKG_MANAGER" ]]; then
        log "WARN" "Gestor de paquetes no detectado. Instala '$package' manualmente."
        return 1
    fi
    case "$OS_TYPE" in
        debian) DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y "$package" ;;
        rhel)   "$PKG_MANAGER" install -y "$package" ;;
        arch)   pacman -S --needed --noconfirm "$package" ;;
        suse)   zypper install -y "$package" ;;
        *)      log "WARN" "OS no soportado para instalación automática: $OS_ID"; return 1 ;;
    esac
}

# Obtener valor efectivo de configuración SSH (usa sshd -T si está disponible y somos root)
get_sshd_effective() {
    local key=$1
    local lc_key
    lc_key="$(echo "$key" | tr '[:upper:]' '[:lower:]')"
    local val=""

    if [[ $EUID -eq 0 ]] && command -v sshd &>/dev/null; then
        val="$(sshd -T 2>/dev/null | awk -v k="$lc_key" '$1 == k {print substr($0, length(k)+2); exit}')"
    fi

    if [[ -z "$val" && -r "$SSHD_CONFIG" ]]; then
        val="$(grep -iE "^[[:space:]]*${key}[[:space:]]+" "$SSHD_CONFIG" "${SSHD_DROPIN_DIR}"/*.conf 2>/dev/null | tail -n1 | awk '{for(i=2;i<=NF;i++) printf "%s%s", $i, (i<NF?" ":""); print ""}')"
    fi
    echo "$val"
}

# ==============================================================================
# MODO AUDITORÍA DE SEGURIDAD VPS (solo lectura)
# ==============================================================================
audit_ssh_config() {
    section "1. Configuración efectiva de SSH"

    if [[ ! -f "$SSHD_CONFIG" ]]; then
        audit_info "No se encontró $SSHD_CONFIG (¿servicio OpenSSH server no instalado en este host?)."
        return
    fi

    if [[ $EUID -ne 0 ]]; then
        audit_info "Ejecutando sin root: algunos parámetros de 'sshd -T' pueden no estar disponibles."
    fi

    local port permit_root pass_auth empty_pass max_auth x11_fwd agent_fwd alive_int kbd_int ciphers
    port="$(get_sshd_effective "port")"
    permit_root="$(get_sshd_effective "permitrootlogin")"
    pass_auth="$(get_sshd_effective "passwordauthentication")"
    empty_pass="$(get_sshd_effective "permitemptypasswords")"
    max_auth="$(get_sshd_effective "maxauthtries")"
    x11_fwd="$(get_sshd_effective "x11forwarding")"
    agent_fwd="$(get_sshd_effective "allowagentforwarding")"
    alive_int="$(get_sshd_effective "clientaliveinterval")"
    kbd_int="$(get_sshd_effective "kbdinteractiveauthentication")"
    ciphers="$(get_sshd_effective "ciphers")"

    # Puerto
    if [[ -z "$port" ]]; then
        audit_info "Port no visible sin root."
    elif [[ "$port" == "22" ]]; then
        audit_warn "SSH escucha en el puerto por defecto (22)." "Cambiar a un puerto alto (1024-65535) reduce ruido de escaneos automatizados."
    else
        audit_pass "SSH configurado en puerto no estándar ($port)."
    fi

    # PermitRootLogin
    case "$(echo "$permit_root" | tr '[:upper:]' '[:lower:]')" in
        no) audit_pass "PermitRootLogin deshabilitado (no)." ;;
        prohibit-password|without-password) audit_warn "PermitRootLogin permite acceso por clave ($permit_root)." "Establece 'PermitRootLogin no' y usa un usuario dedicado con sudo." ;;
        "") audit_info "PermitRootLogin no determinado (requiere sudo para leer 'sshd -T')." ;;
        *)  audit_fail "PermitRootLogin inseguro ($permit_root)." "Configura 'PermitRootLogin no'." ;;
    esac

    # PasswordAuthentication
    case "$(echo "$pass_auth" | tr '[:upper:]' '[:lower:]')" in
        no) audit_pass "PasswordAuthentication deshabilitado (solo claves SSH)." ;;
        yes) audit_fail "PasswordAuthentication está habilitado (yes)." "Configura autenticación por clave Ed25519 y desactiva contraseñas." ;;
        "") audit_info "PasswordAuthentication no determinado." ;;
        *)  audit_warn "PasswordAuthentication valor inusual: $pass_auth" ;;
    esac

    # KbdInteractiveAuthentication
    case "$(echo "$kbd_int" | tr '[:upper:]' '[:lower:]')" in
        no) audit_pass "KbdInteractiveAuthentication deshabilitado." ;;
        yes) audit_warn "KbdInteractiveAuthentication está habilitado." "Configura 'KbdInteractiveAuthentication no' salvo que uses MFA/PAM." ;;
        "") ;;
    esac

    # PermitEmptyPasswords
    case "$(echo "$empty_pass" | tr '[:upper:]' '[:lower:]')" in
        no) audit_pass "PermitEmptyPasswords deshabilitado." ;;
        yes) audit_fail "PermitEmptyPasswords está habilitado." "Configura 'PermitEmptyPasswords no' de inmediato." ;;
        "") ;;
    esac

    # MaxAuthTries
    if [[ -n "$max_auth" ]]; then
        if [[ "$max_auth" =~ ^[0-9]+$ ]] && (( max_auth <= 4 )); then
            audit_pass "MaxAuthTries adecuado ($max_auth)."
        else
            audit_warn "MaxAuthTries elevado ($max_auth)." "Limítalo a 3 o 4 intentos."
        fi
    fi

    # X11Forwarding & AllowAgentForwarding
    [[ "$(echo "$x11_fwd" | tr '[:upper:]' '[:lower:]')" == "no" ]] \
        && audit_pass "X11Forwarding deshabilitado." \
        || [[ -n "$x11_fwd" ]] && audit_warn "X11Forwarding está activo ($x11_fwd)." "Establece 'X11Forwarding no' en servidores VPS."

    [[ "$(echo "$agent_fwd" | tr '[:upper:]' '[:lower:]')" == "no" ]] \
        && audit_pass "AllowAgentForwarding deshabilitado." \
        || [[ -n "$agent_fwd" ]] && audit_warn "AllowAgentForwarding está activo ($agent_fwd)." "Establece 'AllowAgentForwarding no' salvo necesidad explícita."

    # ClientAliveInterval
    if [[ -n "$alive_int" ]]; then
        if [[ "$alive_int" =~ ^[0-9]+$ ]] && (( alive_int > 0 && alive_int <= 600 )); then
            audit_pass "ClientAliveInterval configurado (${alive_int}s)."
        else
            audit_warn "ClientAliveInterval sin timeout seguro (${alive_int}s)." "Recomendado: ClientAliveInterval 300 y ClientAliveCountMax 2."
        fi
    fi

    # Cifrados débiles
    if [[ -n "$ciphers" ]]; then
        if echo "$ciphers" | grep -qiE '(arcfour|3des-cbc|aes[0-9]+-cbc|blowfish|cast128)'; then
            audit_fail "Se detectan cifrados SSH débiles/CBC: $ciphers" "Restringe Ciphers a chacha20-poly1305 y aes256-gcm."
        else
            audit_pass "Lista de cifrados SSH sin algoritmos heredados débiles."
        fi
    fi
}

audit_firewall_and_ports() {
    section "2. Firewall y superficie de red expuesta"

    local fw_active=false
    if command -v ufw &>/dev/null; then
        if ufw status 2>/dev/null | grep -qi "Status: active"; then
            audit_pass "Firewall UFW activo."
            fw_active=true
        else
            audit_warn "UFW instalado pero inactivo (o requiere sudo para consultar)." "Actívalo con 'sudo ufw enable' tras permitir tu puerto SSH."
        fi
    fi
    if command -v firewall-cmd &>/dev/null && command -v systemctl &>/dev/null; then
        if systemctl is-active --quiet firewalld 2>/dev/null; then
            audit_pass "Firewall firewalld activo."
            fw_active=true
        fi
    fi
    if command -v nft &>/dev/null && [[ $EUID -eq 0 ]]; then
        local rules_count
        rules_count="$(nft list ruleset 2>/dev/null | wc -l || echo 0)"
        if (( rules_count > 5 )); then
            audit_pass "Reglas nftables activas ($rules_count líneas)."
            fw_active=true
        fi
    fi
    if [[ "$fw_active" == false ]]; then
        audit_fail "No se detectó ningún firewall activo (ufw/firewalld/nftables)." "Configura UFW o firewalld siguiendo política de denegación por defecto."
    fi

    # Puertos en escucha fuera de loopback
    if command -v ss &>/dev/null; then
        local exposed
        exposed="$(ss -tulnH 2>/dev/null | awk '$5 !~ /^(127\.|\[::1\]|::1)/ {print $1, $5}' | sort -u)"
        if [[ -n "$exposed" ]]; then
            local count
            count="$(echo "$exposed" | wc -l)"
            audit_info "Servicios escuchando fuera de loopback ($count):"
            while IFS= read -r line; do
                emit "         $line" "         ${BLUE}•${NC} $line"
            done <<< "$exposed"
        else
            audit_pass "Sin puertos TCP/UDP escuchando fuera de loopback."
        fi
    else
        audit_info "Comando 'ss' no disponible para listar puertos en escucha."
    fi
}

audit_intrusion_and_updates() {
    section "3. Prevención de intrusiones y actualizaciones de seguridad"

    if command -v fail2ban-client &>/dev/null; then
        if command -v systemctl &>/dev/null && systemctl is-active --quiet fail2ban 2>/dev/null; then
            audit_pass "Fail2Ban instalado y activo."
        else
            audit_warn "Fail2Ban instalado pero no está activo." "Actívalo con 'sudo systemctl enable --now fail2ban'."
        fi
    elif command -v cscli &>/dev/null; then
        if command -v systemctl &>/dev/null && systemctl is-active --quiet crowdsec 2>/dev/null; then
            audit_pass "CrowdSec instalado y activo."
        else
            audit_warn "CrowdSec instalado pero inactivo." "Revisa el servicio 'crowdsec'."
        fi
    else
        audit_warn "No se detectó IPS/bloqueo de fuerza bruta (Fail2Ban o CrowdSec)." "Instala Fail2Ban o CrowdSec para mitigar fuerza bruta SSH."
    fi

    case "$OS_TYPE" in
        debian)
            if dpkg -s unattended-upgrades &>/dev/null; then
                if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]] && grep -q '"1"' /etc/apt/apt.conf.d/20auto-upgrades; then
                    audit_pass "Actualizaciones automáticas (unattended-upgrades) habilitadas."
                else
                    audit_warn "unattended-upgrades instalado pero no activado en 20auto-upgrades." "Ejecuta 'sudo dpkg-reconfigure -plow unattended-upgrades'."
                fi
            else
                audit_warn "unattended-upgrades no está instalado." "Instálalo para aplicar parches de seguridad críticos automáticamente."
            fi
            ;;
        rhel)
            if rpm -q dnf-automatic &>/dev/null 2>&1; then
                audit_pass "dnf-automatic instalado."
            else
                audit_warn "dnf-automatic no instalado." "Instala 'dnf-automatic' para actualizaciones de seguridad automáticas."
            fi
            ;;
        *)
            audit_info "Comprobación automática de parches no implementada para $OS_ID; verifica tu política de updates."
            ;;
    esac
}

audit_sysctl() {
    section "4. Parámetros de kernel y red (baseline CIS sysctl)"

    local -A checks=(
        ["net.ipv4.ip_forward"]="0|Reenvío IPv4 desactivado (salvo routers/VPN/Docker)"
        ["net.ipv4.conf.all.rp_filter"]="1|Protección contra IP spoofing (rp_filter)"
        ["net.ipv4.tcp_syncookies"]="1|Protección contra ataques SYN flood"
        ["net.ipv4.conf.all.accept_redirects"]="0|Bloqueo de redirecciones ICMP IPv4"
        ["net.ipv4.conf.all.send_redirects"]="0|No enviar redirecciones ICMP"
        ["net.ipv4.conf.all.accept_source_route"]="0|Bloqueo de source routing IPv4"
        ["kernel.randomize_va_space"]="2|ASLR completo habilitado"
        ["fs.protected_hardlinks"]="1|Protección contra abuso de hardlinks"
        ["fs.protected_symlinks"]="1|Protección contra abuso de symlinks"
    )

    if ! command -v sysctl &>/dev/null; then
        audit_info "Comando 'sysctl' no disponible."
        return
    fi

    for key in "${!checks[@]}"; do
        local spec="${checks[$key]}"
        local expected="${spec%%|*}"
        local desc="${spec#*|}"
        local current
        current="$(sysctl -n "$key" 2>/dev/null || echo "")"
        if [[ -z "$current" ]]; then
            continue
        fi
        if [[ "$current" == "$expected" ]]; then
            audit_pass "$desc ($key = $current)."
        else
            audit_warn "$desc ($key = $current; esperado $expected)." "Añade '$key = $expected' en $SYSCTL_DROPIN y ejecuta 'sysctl --system'."
        fi
    done
}

audit_accounts_and_perms() {
    section "5. Higiene de cuentas y permisos críticos"

    # Cuentas con UID 0 adicionales
    if [[ -r /etc/passwd ]]; then
        local uid0
        uid0="$(awk -F: '($3 == 0) {print $1}' /etc/passwd | tr '\n' ' ' | sed 's/ $//')"
        if [[ "$uid0" == "root" ]]; then
            audit_pass "Única cuenta con UID 0: root."
        else
            audit_fail "Múltiples cuentas con UID 0 detectadas: $uid0" "Elimina o degrada privilegios de cualquier cuenta distinta de root."
        fi
    fi

    # Permisos de /etc/shadow
    if [[ -e /etc/shadow ]]; then
        local shadow_perm
        shadow_perm="$(stat -c "%a" /etc/shadow 2>/dev/null || echo "")"
        if [[ "$shadow_perm" == "640" || "$shadow_perm" == "600" || "$shadow_perm" == "0" || "$shadow_perm" == "400" ]]; then
            audit_pass "Permisos de /etc/shadow seguros ($shadow_perm)."
        else
            audit_fail "Permisos de /etc/shadow demasiado abiertos ($shadow_perm)." "Ejecuta 'sudo chmod 640 /etc/shadow'."
        fi
    fi

    # Contraseñas vacías (solo root)
    if [[ $EUID -eq 0 && -r /etc/shadow ]]; then
        local empty_users
        empty_users="$(awk -F: '($2 == "" ) {print $1}' /etc/shadow | tr '\n' ' ' | sed 's/ $//')"
        if [[ -z "$empty_users" ]]; then
            audit_pass "No se detectaron cuentas con contraseña vacía en /etc/shadow."
        else
            audit_fail "Cuentas con contraseña vacía: $empty_users" "Bloquea esas cuentas ('passwd -l <usuario>') o asigna contraseña segura."
        fi
    fi

    # Permisos de sshd_config y ~/.ssh
    if [[ -f "$SSHD_CONFIG" ]]; then
        local sshd_perm
        sshd_perm="$(stat -c "%a" "$SSHD_CONFIG" 2>/dev/null || echo "")"
        if [[ "$sshd_perm" == "600" || "$sshd_perm" == "644" ]]; then
            audit_pass "Permisos de $SSHD_CONFIG correctos ($sshd_perm)."
        else
            audit_warn "Permisos de $SSHD_CONFIG inusuales ($sshd_perm)." "Recomendado: chmod 600 $SSHD_CONFIG."
        fi
    fi
}

run_audit() {
    banner
    log "INFO" "Iniciando auditoría de seguridad VPS (modo solo lectura) en $(hostname 2>/dev/null || echo 'host')..."
    detect_os
    audit_info "Sistema detectado: ${OS_ID} (${OS_TYPE})"

    audit_ssh_config
    audit_firewall_and_ports
    audit_intrusion_and_updates
    audit_sysctl
    audit_accounts_and_perms

    # Cálculo de puntuación
    local total=$((AUDIT_PASS + AUDIT_WARN + AUDIT_FAIL))
    local score=0
    if (( total > 0 )); then
        score=$(( (AUDIT_PASS * 100 + AUDIT_WARN * 50) / total ))
    fi

    section "Resumen de la auditoría"
    emit "PASS: $AUDIT_PASS | WARN: $AUDIT_WARN | FAIL: $AUDIT_FAIL | INFO: $AUDIT_INFO" \
         "${GREEN}PASS: $AUDIT_PASS${NC} | ${YELLOW}WARN: $AUDIT_WARN${NC} | ${RED}FAIL: $AUDIT_FAIL${NC} | ${BLUE}INFO: $AUDIT_INFO${NC}"

    local rating_color="$GREEN"
    local rating_label="EXCELENTE"
    if (( score < 50 )); then
        rating_color="$RED"; rating_label="CRÍTICO"
    elif (( score < 75 )); then
        rating_color="$YELLOW"; rating_label="MEJORABLE"
    elif (( score < 90 )); then
        rating_color="$CYAN"; rating_label="BUENO"
    fi

    emit "Puntuación estimada: ${score}/100 (${rating_label})" \
         "${BOLD}Puntuación estimada:${NC} ${rating_color}${BOLD}${score}/100 (${rating_label})${NC}"

    if [[ -n "$REPORT_FILE" ]]; then
        printf '%s\n' "${REPORT_LINES[@]}" > "$REPORT_FILE"
        log "SUCCESS" "Informe guardado en: $REPORT_FILE"
    fi
}

# ==============================================================================
# MODO HARDENING INTERACTIVO
# ==============================================================================
backup_config() {
    if [[ "$DRY_RUN" == true ]]; then
        log "INFO" "[DRY-RUN] Se crearía backup con timestamp en $BACKUP_DIR"
        return
    fi
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_DIR"
    local timestamp
    timestamp="$(date +%Y%m%d_%H%M%S)"
    LAST_BACKUP_FILE="${BACKUP_DIR}/sshd_config.backup.${timestamp}"
    cp -a "$SSHD_CONFIG" "$LAST_BACKUP_FILE"
    if [[ -f "$SSHD_DROPIN_FILE" ]]; then
        cp -a "$SSHD_DROPIN_FILE" "${BACKUP_DIR}/99-hardening.conf.backup.${timestamp}"
    fi
    log "SUCCESS" "Backup creado: $LAST_BACKUP_FILE"
}

configure_port() {
    section "Puerto SSH"
    if prompt_confirm "¿Deseas cambiar el puerto SSH (actualmente 22)?" "Y"; then
        while true; do
            read -r -p "Nuevo puerto SSH [1024-65535]: " SSH_PORT
            if [[ "$SSH_PORT" =~ ^[0-9]+$ ]] && (( SSH_PORT >= 1024 && SSH_PORT <= 65535 )); then
                log "INFO" "Puerto seleccionado: $SSH_PORT"
                break
            fi
            log "WARN" "Puerto inválido. Introduce un valor entre 1024 y 65535."
        done
    else
        SSH_PORT=22
        log "INFO" "Manteniendo puerto 22."
    fi
}

create_or_select_user() {
    section "Usuario SSH dedicado"
    local sudo_group="sudo"
    [[ "$OS_TYPE" == "rhel" || "$OS_TYPE" == "arch" ]] && sudo_group="wheel"

    if prompt_confirm "¿Deseas crear un nuevo usuario con permisos ${sudo_group}?" "Y"; then
        read -r -p "Nombre del nuevo usuario: " NEW_USER
        if [[ -z "$NEW_USER" || "$NEW_USER" == "root" ]]; then
            log "ERROR" "Nombre de usuario inválido."
            exit 1
        fi
        if id "$NEW_USER" &>/dev/null; then
            log "WARN" "El usuario '$NEW_USER' ya existe; se reutilizará."
        elif [[ "$DRY_RUN" == true ]]; then
            log "INFO" "[DRY-RUN] Se crearía el usuario '$NEW_USER' en el grupo '$sudo_group'."
        else
            useradd -m -s /bin/bash "$NEW_USER"
            passwd "$NEW_USER"
            usermod -aG "$sudo_group" "$NEW_USER"
            log "SUCCESS" "Usuario '$NEW_USER' creado y añadido a '$sudo_group'."
        fi
        TARGET_USER="$NEW_USER"
    else
        read -r -p "Usuario existente para acceso SSH: " TARGET_USER
        if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
            log "ERROR" "No se permite seleccionar root como usuario SSH dedicado."
            exit 1
        fi
        if ! id "$TARGET_USER" &>/dev/null; then
            log "ERROR" "El usuario '$TARGET_USER' no existe."
            exit 1
        fi
    fi
}

setup_keys() {
    section "Autenticación por clave pública (Ed25519)"
    if [[ "$DRY_RUN" == true ]]; then
        log "INFO" "[DRY-RUN] Se configurarían claves autorizadas para '$TARGET_USER'."
        return
    fi

    local user_home ssh_dir authorized_keys
    user_home="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
    ssh_dir="${user_home}/.ssh"
    authorized_keys="${ssh_dir}/authorized_keys"

    mkdir -p "$ssh_dir"
    touch "$authorized_keys"

    echo "1) Pegar clave pública existente"
    echo "2) Importar desde un archivo (.pub)"
    echo "3) Generar nuevo par Ed25519 (descargar la privada antes de continuar)"
    echo "4) Omitir (ya configurada)"
    read -r -p "Opción [1-4]: " key_opt

    case "$key_opt" in
        1)
            read -r -p "Pega tu clave pública: " pub_key
            if [[ "$pub_key" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-) ]]; then
                echo "$pub_key" >> "$authorized_keys"
                log "SUCCESS" "Clave añadida a $authorized_keys."
            else
                log "WARN" "Formato de clave no reconocido. No se añadió."
            fi
            ;;
        2)
            read -r -p "Ruta al archivo .pub: " key_file
            if [[ -f "$key_file" ]]; then
                cat "$key_file" >> "$authorized_keys"
                log "SUCCESS" "Clave importada desde $key_file."
            else
                log "ERROR" "Archivo no encontrado: $key_file"
            fi
            ;;
        3)
            sudo -u "$TARGET_USER" ssh-keygen -t ed25519 -f "${ssh_dir}/id_ed25519" -N ""
            cat "${ssh_dir}/id_ed25519.pub" >> "$authorized_keys"
            log "SUCCESS" "Par Ed25519 generado. GUARDA la clave privada y bórrala del servidor:"
            cat "${ssh_dir}/id_ed25519"
            read -r -p "Pulsa Enter cuando hayas guardado tu clave privada..." _
            ;;
        *)
            log "INFO" "Configuración de claves omitida."
            ;;
    esac

    chmod 700 "$ssh_dir"
    chmod 600 "$authorized_keys"
    chown -R "$TARGET_USER:$TARGET_USER" "$ssh_dir"
}

write_sshd_dropin() {
    section "Aplicar drop-in de hardening SSH"

    local content
    content="$(cat <<EOF
# Generado por secure-ssh v${VERSION} ($(date -Iseconds))
Port ${SSH_PORT}
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM yes
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitUserEnvironment no
ClientAliveInterval 300
ClientAliveCountMax 2
LogLevel VERBOSE
AllowUsers ${TARGET_USER}
EOF
)"

    if [[ "$DRY_RUN" == true ]]; then
        log "INFO" "[DRY-RUN] Se escribiría en $SSHD_DROPIN_FILE:"
        echo "$content"
        return
    fi

    mkdir -p "$SSHD_DROPIN_DIR"
    printf '%s\n' "$content" > "$SSHD_DROPIN_FILE"
    chmod 600 "$SSHD_DROPIN_FILE"

    # Validar sintaxis antes de reiniciar
    if ! sshd -t; then
        log "ERROR" "Error de sintaxis en la configuración SSH. Revirtiendo $SSHD_DROPIN_FILE..."
        rm -f "$SSHD_DROPIN_FILE"
        exit 1
    fi
    log "SUCCESS" "Drop-in validado con 'sshd -t': $SSHD_DROPIN_FILE"
}

configure_firewall() {
    section "Firewall (UFW / firewalld)"
    if [[ "$DRY_RUN" == true ]]; then
        log "INFO" "[DRY-RUN] Se configuraría firewall permitiendo ${SSH_PORT}/tcp."
        return
    fi

    if [[ "$OS_TYPE" == "debian" || "$OS_TYPE" == "arch" ]] && command -v ufw &>/dev/null; then
        if prompt_confirm "¿Configurar UFW para permitir ${SSH_PORT}/tcp?" "Y"; then
            ufw allow "${SSH_PORT}/tcp"
            if [[ "$SSH_PORT" != "22" ]] && prompt_confirm "¿Cerrar puerto 22/tcp en UFW?" "Y"; then
                ufw delete allow 22/tcp || true
            fi
            if prompt_confirm "¿Habilitar UFW ahora?" "Y"; then
                ufw --force enable
            fi
            log "SUCCESS" "UFW actualizado."
        fi
    elif command -v firewall-cmd &>/dev/null; then
        if prompt_confirm "¿Configurar firewalld para permitir ${SSH_PORT}/tcp?" "Y"; then
            systemctl enable --now firewalld
            firewall-cmd --permanent --zone=public --add-port="${SSH_PORT}/tcp"
            if [[ "$SSH_PORT" != "22" ]] && prompt_confirm "¿Eliminar servicio ssh (22) de firewalld?" "Y"; then
                firewall-cmd --permanent --zone=public --remove-service=ssh || true
            fi
            firewall-cmd --reload
            log "SUCCESS" "firewalld actualizado."
        fi
    else
        log "WARN" "No se detectó UFW ni firewalld. Configura tu firewall manualmente permitiendo ${SSH_PORT}/tcp."
    fi
}

configure_fail2ban() {
    section "Fail2Ban (protección fuerza bruta)"
    if ! prompt_confirm "¿Instalar y configurar Fail2Ban para SSH?" "Y"; then
        log "INFO" "Fail2Ban omitido."
        return
    fi
    if [[ "$DRY_RUN" == true ]]; then
        log "INFO" "[DRY-RUN] Se instalaría Fail2Ban y se configuraría /etc/fail2ban/jail.d/sshd-hardening.local."
        return
    fi
    if ! command -v fail2ban-client &>/dev/null; then
        install_pkg fail2ban || return
    fi
    mkdir -p /etc/fail2ban/jail.d
    cat > /etc/fail2ban/jail.d/sshd-hardening.local <<EOF
[sshd]
enabled = true
port = ${SSH_PORT}
maxretry = 3
findtime = 600
bantime = 3600
EOF
    systemctl enable --now fail2ban
    systemctl restart fail2ban
    log "SUCCESS" "Fail2Ban configurado para el puerto ${SSH_PORT}."
}

configure_unattended_upgrades() {
    section "Actualizaciones automáticas de seguridad"
    if [[ "$OS_TYPE" != "debian" ]]; then
        log "INFO" "Paso automático disponible actualmente para sistemas Debian/Ubuntu."
        return
    fi
    if ! prompt_confirm "¿Activar unattended-upgrades para parches de seguridad?" "Y"; then
        return
    fi
    if [[ "$DRY_RUN" == true ]]; then
        log "INFO" "[DRY-RUN] Se instalaría y activaría unattended-upgrades."
        return
    fi
    install_pkg unattended-upgrades || return
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<EOF
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
    log "SUCCESS" "Actualizaciones automáticas activadas."
}

configure_sysctl() {
    section "Hardening de kernel y red (sysctl CIS)"
    if ! prompt_confirm "¿Aplicar drop-in de hardening sysctl en ${SYSCTL_DROPIN}?" "Y"; then
        return
    fi
    local content
    content="$(cat <<EOF
# Generado por secure-ssh v${VERSION}
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
kernel.randomize_va_space = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF
)"
    if [[ "$DRY_RUN" == true ]]; then
        log "INFO" "[DRY-RUN] Se escribiría ${SYSCTL_DROPIN} y se ejecutaría sysctl --system."
        return
    fi
    printf '%s\n' "$content" > "$SYSCTL_DROPIN"
    sysctl --system >/dev/null
    log "SUCCESS" "Parámetros sysctl aplicados desde ${SYSCTL_DROPIN}."
}

apply_and_verify() {
    section "Aplicación y verificación segura"
    if [[ "$DRY_RUN" == true ]]; then
        log "SUCCESS" "[DRY-RUN] Simulación completada sin modificar el sistema."
        return
    fi

    if prompt_confirm "¿Reiniciar servicio '${SSH_SERVICE}' ahora?" "Y"; then
        systemctl restart "$SSH_SERVICE"
        log "SUCCESS" "Servicio '${SSH_SERVICE}' reiniciado."
        echo -e "${YELLOW}================================================================${NC}"
        echo -e "${YELLOW} NO CIERRES ESTA SESIÓN TODAVÍA${NC}"
        echo -e " Abre OTRA terminal y verifica acceso con:"
        echo -e " ${GREEN}ssh -p ${SSH_PORT} ${TARGET_USER}@<IP-DEL-SERVIDOR>${NC}"
        echo -e "${YELLOW}================================================================${NC}"

        if prompt_confirm "¿Has confirmado acceso SSH en la nueva sesión?" "N"; then
            log "SUCCESS" "Hardening completado y verificado."
        else
            log "WARN" "Revirtiendo drop-in SSH por seguridad..."
            rm -f "$SSHD_DROPIN_FILE"
            if [[ -n "$LAST_BACKUP_FILE" && -f "$LAST_BACKUP_FILE" ]]; then
                cp -a "$LAST_BACKUP_FILE" "$SSHD_CONFIG"
            fi
            systemctl restart "$SSH_SERVICE"
            log "INFO" "Configuración anterior restaurada."
        fi
    fi
}

run_interactive() {
    banner
    [[ "$DRY_RUN" == false ]] && check_root
    detect_os
    log "INFO" "Sistema detectado: ${OS_ID} (${OS_TYPE}) | Servicio SSH: ${SSH_SERVICE}"
    [[ "$DRY_RUN" == true ]] && log "WARN" "Modo DRY-RUN activo: no se aplicará ningún cambio."

    backup_config
    configure_port
    create_or_select_user
    setup_keys
    write_sshd_dropin
    configure_firewall
    configure_fail2ban
    configure_unattended_upgrades
    configure_sysctl
    apply_and_verify
}

# ==============================================================================
# Parseo de argumentos y punto de entrada
# ==============================================================================
while [[ $# -gt 0 ]]; do
    case "$1" in
        --audit)     MODE="audit"; shift ;;
        --dry-run)   DRY_RUN=true; shift ;;
        --report)
            if [[ -z "${2:-}" ]]; then
                log "ERROR" "Falta la ruta de archivo para --report."
                exit 1
            fi
            REPORT_FILE="$2"
            shift 2
            ;;
        --no-banner) NO_BANNER=true; shift ;;
        -v|--version) echo "secure-ssh v${VERSION}"; exit 0 ;;
        -h|--help)   usage; exit 0 ;;
        *)
            log "ERROR" "Opción desconocida: $1"
            usage
            exit 1
            ;;
    esac
done

case "$MODE" in
    audit) run_audit ;;
    *)     run_interactive ;;
esac
