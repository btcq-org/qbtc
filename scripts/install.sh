#!/bin/bash
set -e

# ========== DEFAULTS ==========
DEFAULT_VERSION="1.2.0"
GITHUB_REPO="qbtc-net/qbtc"
INSTALL_DIR="/usr/local/bin"
QBTCD_HOME="$HOME/.qbtc"
ARCH="linux-amd64"
# genesis.json is an asset of the release being installed; its URL is set in
# init_qbtcd, once the version is known. QBTC_GENESIS_URL overrides it.
GENESIS_URL="${QBTC_GENESIS_URL:-}"
# The qbtc-1 genesis.bin snapshot is hosted outside GitHub and its URL is not
# yet published. Set QBTC_GENESIS_BIN_URL to download it from a mirror; it is
# still checked against the hash in the release's sha256sum.txt.
GENESIS_BIN_URL="${QBTC_GENESIS_BIN_URL:-}"
COSMOVISOR_URL="https://github.com/cosmos/cosmos-sdk/releases/download/cosmovisor%2Fv1.7.1/cosmovisor-v1.7.1-linux-amd64.tar.gz"
# From SHA256SUMS-cosmovisor-v1.7.1.txt in the cosmovisor v1.7.1 release.
COSMOVISOR_SHA256="014d9a9f8b5b3322642b450943e8fd5323a9b805f26aec9b24d52cc7c4c3bcff"
CHAIN_ID="${QBTC_CHAIN_ID:-qbtc-1}"
# Comma-separated HTTPS RPC servers for state sync, run by different
# operators. At least two are required: the trust hash must match on each.
STATESYNC_RPCS="${QBTC_STATESYNC_RPCS:-}"
# Optional published trust height and hash; every RPC server must agree.
TRUST_HEIGHT="${QBTC_TRUST_HEIGHT:-}"
TRUST_HASH="${QBTC_TRUST_HASH:-}"
# Optional persistent peers; by default the first RPC server's node, port 26656.
PERSISTENT_PEERS="${QBTC_PERSISTENT_PEERS:-}"

# ========== COLORS ==========
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# ========== STATE ==========
INSTALLED_QBTCD=false
INSTALLED_COSMOVISOR=false
USE_COSMOVISOR=false
SETUP_QBTCD_SERVICE=false
VERSION=""

# ========== UTILITY FUNCTIONS ==========

print_header() {
    echo ""
    echo -e "${YELLOW}=== $1 ===${NC}"
    echo ""
}

print_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

# ask_yn "Question?" "y|n" - returns 0 for yes, 1 for no
ask_yn() {
    local prompt="$1"
    local default="$2"
    local response

    if [[ "$default" == "y" || "$default" == "Y" ]]; then
        prompt="$prompt [Y/n]: "
    else
        prompt="$prompt [y/N]: "
    fi

    read -r -p "$prompt" response < /dev/tty
    response="${response:-$default}"

    case "$response" in
        [yY][eE][sS]|[yY]) return 0 ;;
        *) return 1 ;;
    esac
}

check_dependencies() {
    local missing=()

    if ! command -v curl &> /dev/null; then
        missing+=("curl")
    fi

    if ! command -v tar &> /dev/null; then
        missing+=("tar")
    fi

    if ! command -v sudo &> /dev/null; then
        missing+=("sudo")
    fi

    if ! command -v sha256sum &> /dev/null; then
        missing+=("sha256sum")
    fi

    if [[ ${#missing[@]} -gt 0 ]]; then
        print_error "Missing required dependencies: ${missing[*]}"
        print_info "Please install them and run this script again."
        exit 1
    fi
}

check_systemctl() {
    if ! command -v systemctl &> /dev/null; then
        print_error "systemctl not found. Systemd is required for service setup."
        print_info "Skipping systemd service configuration."
        return 1
    fi
    return 0
}

show_help() {
    cat << EOF
Usage: $(basename "$0") [OPTIONS]

Install the qbtcd binary from GitHub releases.

Options:
    -v, --version VERSION    Specify version to install (default: $DEFAULT_VERSION)
    -h, --help               Show this help message

Environment Variables:
    QBTC_VERSION             Alternative way to specify version

Examples:
    $(basename "$0")                     # Install default version interactively
    $(basename "$0") -v 1.2.0            # Install version 1.2.0
    QBTC_VERSION=1.2.0 $(basename "$0")  # Install version 1.2.0 via env var

EOF
}

# ========== ARGUMENT PARSING ==========

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -v|--version)
                if [[ -z "$2" || "$2" == -* ]]; then
                    print_error "Option $1 requires a version argument"
                    show_help
                    exit 1
                fi
                VERSION="$2"
                shift 2
                ;;
            -h|--help)
                show_help
                exit 0
                ;;
            *)
                print_error "Unknown option: $1"
                show_help
                exit 1
                ;;
        esac
    done

    # Priority: CLI arg > env var > default
    if [[ -z "$VERSION" ]]; then
        VERSION="${QBTC_VERSION:-$DEFAULT_VERSION}"
    fi
}

# ========== CHECKSUM FUNCTIONS ==========

# release_sha256 NAME prints the SHA-256 of NAME listed in the release's
# sha256sum.txt, or nothing if it is not listed.
release_sha256() {
    local name="$1"
    curl -fsSL "https://github.com/${GITHUB_REPO}/releases/download/v${VERSION}/sha256sum.txt" 2>/dev/null |
        awk -v name="$name" '$2 == name || $2 == "*" name {print $1}'
}

# verify_sha256 FILE EXPECTED fails unless FILE hashes to EXPECTED.
verify_sha256() {
    local file="$1"
    local expected="$2"
    if [[ -z "$expected" ]]; then
        print_error "No SHA-256 known for $(basename "$file"); refusing to use it"
        return 1
    fi
    if ! echo "$expected  $file" | sha256sum -c --status; then
        print_error "Checksum verification failed for $(basename "$file")"
        return 1
    fi
    print_success "Checksum verified for $(basename "$file")"
}

# check_genesis_chain_id FILE fails unless FILE is the genesis of CHAIN_ID.
# The checksum proves the file is the one published, not that it is for the
# chain this node is configured for.
check_genesis_chain_id() {
    local file="$1"
    local chain_id
    if ! command -v jq &> /dev/null; then
        print_error "jq is required to check genesis.json. Please install jq and try again."
        return 1
    fi
    chain_id=$(jq -r .chain_id "$file" 2>/dev/null)
    if [[ "$chain_id" != "$CHAIN_ID" ]]; then
        print_error "genesis.json is for chain-id '${chain_id}', not ${CHAIN_ID}"
        return 1
    fi
}

# download_verified URL DEST EXPECTED [CHECK] downloads URL, checks it against
# EXPECTED and, if given, the CHECK function, and only then moves it to DEST.
download_verified() {
    local url="$1"
    local dest="$2"
    local expected="$3"
    local check="${4:-}"
    local tmp="${dest}.download"
    # refuse before downloading: genesis.bin is large
    if [[ -z "$expected" ]]; then
        print_error "No SHA-256 known for $(basename "$dest"); refusing to download it"
        return 1
    fi
    if ! curl -fL --progress-bar "$url" -o "$tmp"; then
        print_error "Failed to download $url"
        rm -f "$tmp"
        return 1
    fi
    if ! verify_sha256 "$tmp" "$expected"; then
        rm -f "$tmp"
        return 1
    fi
    if [[ -n "$check" ]] && ! "$check" "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    mv "$tmp" "$dest"
}

# ========== INSTALLATION FUNCTIONS ==========

download_and_install_qbtcd() {
    print_header "Installing qbtcd"

    local archive="qbtcd-${VERSION}-${ARCH}.tar.gz"
    local url="https://github.com/${GITHUB_REPO}/releases/download/v${VERSION}/${archive}"
    local checksum_url="https://github.com/${GITHUB_REPO}/releases/download/v${VERSION}/sha256sum.txt"
    local tmp_dir
    local expected_checksum

    tmp_dir=$(mktemp -d)

    print_info "Downloading qbtcd v${VERSION}..."
    if ! curl -fsSL "$url" -o "$tmp_dir/$archive"; then
        print_error "Failed to download qbtcd from $url"
        rm -rf "$tmp_dir"
        return 1
    fi

    print_info "Downloading checksum file..."
    if ! curl -fsSL "$checksum_url" -o "$tmp_dir/sha256sum.txt"; then
        print_error "Failed to download checksum file from $checksum_url"
        rm -rf "$tmp_dir"
        return 1
    fi

    print_info "Verifying checksum..."
    expected_checksum=$(grep "  ${archive}$" "$tmp_dir/sha256sum.txt" | awk '{print $1}')
    if [[ -z "$expected_checksum" ]]; then
        print_error "Checksum for $archive not found in sha256sum.txt"
        rm -rf "$tmp_dir"
        return 1
    fi

    if ! (cd "$tmp_dir" && echo "$expected_checksum  $archive" | sha256sum -c --status); then
        print_error "Checksum verification failed for $archive"
        rm -rf "$tmp_dir"
        return 1
    fi
    print_success "Checksum verified"

    print_info "Extracting archive..."
    tar -xzf "$tmp_dir/$archive" -C "$tmp_dir"

    print_info "Installing qbtcd to ${INSTALL_DIR} (requires sudo)..."
    sudo install -m 755 "$tmp_dir/qbtcd" "$INSTALL_DIR/qbtcd"

    rm -rf "$tmp_dir"
    print_success "qbtcd installed successfully"
    INSTALLED_QBTCD=true
}

download_and_install_cosmovisor() {
    print_header "Installing cosmovisor"

    local tmp_dir
    tmp_dir=$(mktemp -d)

    print_info "Downloading cosmovisor..."
    if ! curl -fsSL "$COSMOVISOR_URL" -o "$tmp_dir/cosmovisor.tar.gz"; then
        print_error "Failed to download cosmovisor from $COSMOVISOR_URL"
        rm -rf "$tmp_dir"
        return 1
    fi

    if ! verify_sha256 "$tmp_dir/cosmovisor.tar.gz" "$COSMOVISOR_SHA256"; then
        rm -rf "$tmp_dir"
        return 1
    fi

    print_info "Extracting archive..."
    tar -xzf "$tmp_dir/cosmovisor.tar.gz" -C "$tmp_dir"

    print_info "Installing cosmovisor to ${INSTALL_DIR} (requires sudo)..."
    sudo install -m 755 "$tmp_dir/cosmovisor" "$INSTALL_DIR/cosmovisor"

    rm -rf "$tmp_dir"
    print_success "cosmovisor installed successfully"
    INSTALLED_COSMOVISOR=true
}

setup_cosmovisor_directories() {
    print_header "Setting up cosmovisor directory structure"

    local cosmovisor_dir="$QBTCD_HOME/cosmovisor"
    local genesis_bin_dir="$cosmovisor_dir/genesis/bin"

    print_info "Creating cosmovisor directories..."
    mkdir -p "$genesis_bin_dir"

    print_info "Copying qbtcd binary to cosmovisor genesis..."
    cp "$INSTALL_DIR/qbtcd" "$genesis_bin_dir/qbtcd"

    print_success "Cosmovisor directory structure created at $cosmovisor_dir"
}

setup_statesync() {
    print_header "Configuring statesync"

    if ! command -v jq &> /dev/null; then
        print_error "jq is required for statesync setup. Please install jq and try again."
        return 1
    fi

    local config_file="$QBTCD_HOME/config/config.toml"
    if [[ ! -f "$config_file" ]]; then
        print_error "config.toml not found at $config_file"
        return 1
    fi

    # Each entry trimmed, https only, none empty and none twice: two entries
    # naming the same server would pass for two independent ones.
    if [[ ",${STATESYNC_RPCS}," == *,,* ]]; then
        print_error "QBTC_STATESYNC_RPCS has an empty entry: $STATESYNC_RPCS"
        return 1
    fi
    local raw=() rpcs=() rpc seen
    IFS=',' read -r -a raw <<< "$STATESYNC_RPCS"
    for rpc in "${raw[@]}"; do
        rpc="${rpc#"${rpc%%[![:space:]]*}"}"
        rpc="${rpc%"${rpc##*[![:space:]]}"}"
        rpc="${rpc%/}"
        if [[ -z "$rpc" ]]; then
            print_error "QBTC_STATESYNC_RPCS has an empty entry: $STATESYNC_RPCS"
            return 1
        fi
        # Plain URL characters only: the list is written into config.toml.
        if [[ ! "$rpc" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%/-]*)?$ ]]; then
            print_error "State sync RPC server $rpc must be an https:// URL"
            return 1
        fi
        for seen in "${rpcs[@]}"; do
            if [[ "$seen" == "$rpc" ]]; then
                print_error "State sync RPC server $rpc is listed twice"
                return 1
            fi
        done
        rpcs+=("$rpc")
    done
    if [[ ${#rpcs[@]} -lt 2 ]]; then
        print_error "State sync needs at least two independent RPC servers: set QBTC_STATESYNC_RPCS=https://rpc-a,https://rpc-b"
        return 1
    fi
    # config.toml gets the list that was checked, not the raw input
    local rpc_servers
    rpc_servers=$(IFS=','; echo "${rpcs[*]}")

    local trust_height="$TRUST_HEIGHT"
    local trust_hash="$TRUST_HASH"
    if [[ -z "$trust_height" ]]; then
        print_info "Querying latest block from ${rpcs[0]}..."
        local latest_height
        latest_height=$(curl -fsS --connect-timeout 5 --max-time 10 "${rpcs[0]}/block" | jq -r .result.block.header.height)
        # Checked before any arithmetic: bash evaluates expressions, and
        # command substitutions, inside an arithmetic operand.
        if [[ ! "$latest_height" =~ ^[0-9]{1,18}$ ]]; then
            print_error "Failed to query latest block height from ${rpcs[0]}"
            return 1
        fi
        if (( 10#$latest_height <= 2000 )); then
            print_error "Chain height ($latest_height) is too low for statesync (need > 2000)"
            return 1
        fi
        trust_height=$((10#$latest_height / 2000 * 2000))
    elif [[ ! "$trust_height" =~ ^[1-9][0-9]{0,17}$ ]]; then
        print_error "QBTC_TRUST_HEIGHT must be a positive block height: $trust_height"
        return 1
    fi
    trust_hash="${trust_hash^^}"
    if [[ -n "$trust_hash" && ! "$trust_hash" =~ ^[0-9A-F]{64}$ ]]; then
        print_error "QBTC_TRUST_HASH must be 64 hex characters: $trust_hash"
        return 1
    fi

    # Every RPC server must report the same hash at the trust height, so one
    # server alone cannot point the node at another chain.
    local hash
    for rpc in "${rpcs[@]}"; do
        hash=$(curl -fsS --connect-timeout 5 --max-time 10 "$rpc/block?height=$trust_height" | jq -r .result.block_id.hash)
        if [[ ! "$hash" =~ ^[0-9A-F]{64}$ ]]; then
            print_error "Failed to query the block hash at height $trust_height from $rpc"
            return 1
        fi
        if [[ -z "$trust_hash" ]]; then
            trust_hash="$hash"
        elif [[ "$hash" != "$trust_hash" ]]; then
            print_error "$rpc reports hash $hash at height $trust_height, expected $trust_hash"
            return 1
        fi
    done

    print_info "Trust height:  $trust_height"
    print_info "Trust hash:    $trust_hash"

    local peers="$PERSISTENT_PEERS"
    if [[ -z "$peers" ]]; then
        local node_id
        node_id=$(curl -fsS --connect-timeout 5 --max-time 10 "${rpcs[0]}/status" | jq -r .result.node_info.id)
        if [[ ! "$node_id" =~ ^[0-9a-f]{40}$ ]]; then
            print_error "Failed to query node ID from ${rpcs[0]}"
            return 1
        fi
        local rpc_host
        rpc_host=$(echo "${rpcs[0]}" | sed -E 's|^https://||; s|[:/].*$||')
        peers="${node_id}@${rpc_host}:26656"
    fi
    local peer_list=() peer
    IFS=',' read -r -a peer_list <<< "$peers"
    for peer in "${peer_list[@]}"; do
        if [[ ! "$peer" =~ ^[0-9a-f]{40}@[A-Za-z0-9.-]+:[0-9]{1,5}$ ]]; then
            print_error "Persistent peer $peer is not node_id@host:port; set QBTC_PERSISTENT_PEERS"
            return 1
        fi
    done
    print_info "Persistent peers: $peers"

    # awk takes the values from its environment and prints them as they are,
    # so none of them is read as a program, unlike in a sed script.
    print_info "Updating config.toml..."
    local tmp_config="${config_file}.tmp"
    SS_RPCS="$rpc_servers" SS_HEIGHT="$trust_height" SS_HASH="$trust_hash" SS_PEERS="$peers" awk '
        /^\[/ { section = $0 }
        section == "[statesync]" && /^enable[[:space:]]*=/ { print "enable = true"; next }
        section == "[statesync]" && /^rpc_servers[[:space:]]*=/ { print "rpc_servers = \"" ENVIRON["SS_RPCS"] "\""; next }
        section == "[statesync]" && /^trust_height[[:space:]]*=/ { print "trust_height = " ENVIRON["SS_HEIGHT"]; next }
        section == "[statesync]" && /^trust_hash[[:space:]]*=/ { print "trust_hash = \"" ENVIRON["SS_HASH"] "\""; next }
        section == "[p2p]" && /^persistent_peers[[:space:]]*=/ { print "persistent_peers = \"" ENVIRON["SS_PEERS"] "\""; next }
        { print }
    ' "$config_file" > "$tmp_config" && mv "$tmp_config" "$config_file"

    print_success "Statesync configured"
}

init_qbtcd() {
    print_header "Initializing qbtcd"

    if [[ -d "$QBTCD_HOME" ]]; then
        print_info "Directory $QBTCD_HOME already exists."

        if ask_yn "Overwrite existing genesis and data?" "n"; then
            print_info "Running qbtcd init with overwrite..."
            qbtcd init qbtc-node --home "$QBTCD_HOME" --chain-id "$CHAIN_ID" --overwrite
            qbtcd comet unsafe-reset-all --home "$QBTCD_HOME"
        else
            print_info "Skipping qbtcd initialization."
            return 1
        fi
    else
        print_info "Running qbtcd init..."
        qbtcd init qbtc-node --home "$QBTCD_HOME" --chain-id "$CHAIN_ID"
    fi

    qbtcd config set client chain-id "$CHAIN_ID" --home "$QBTCD_HOME"
    if [[ -z "$GENESIS_URL" ]]; then
        GENESIS_URL="https://github.com/${GITHUB_REPO}/releases/download/v${VERSION}/genesis.json"
    fi
    print_info "Downloading genesis.json..."
    local genesis_sha256="${QBTC_GENESIS_SHA256:-$(release_sha256 genesis.json)}"
    if ! download_verified "$GENESIS_URL" "$QBTCD_HOME/config/genesis.json" "$genesis_sha256" check_genesis_chain_id; then
        return 1
    fi

    if [[ -z "$STATESYNC_RPCS" ]]; then
        read -r -p "State sync RPC servers, at least two https:// URLs separated by commas (empty to skip state sync): " STATESYNC_RPCS < /dev/tty
        if [[ -z "$STATESYNC_RPCS" ]]; then
            print_info "No state sync RPC servers given; skipping state sync."
        fi
    fi
    if [[ -n "$STATESYNC_RPCS" ]] && ask_yn "Use statesync to bootstrap from the network?" "y"; then
        setup_statesync
    elif [[ -z "$GENESIS_BIN_URL" ]]; then
        print_info "The genesis.bin snapshot for ${CHAIN_ID} is not yet published; skipping it."
        print_info "To use a copy of your own, set QBTC_GENESIS_BIN_URL or place it at $QBTCD_HOME/config/genesis.bin."
    elif ask_yn "Download genesis.bin snapshot? (large file)" "n"; then
        print_info "Downloading genesis.bin (this may take a while)..."
        local genesis_bin_sha256="${QBTC_GENESIS_BIN_SHA256:-$(release_sha256 genesis.bin)}"
        if ! download_verified "$GENESIS_BIN_URL" "$QBTCD_HOME/config/genesis.bin" "$genesis_bin_sha256"; then
            return 1
        fi
        print_success "genesis.bin downloaded"
    fi

    print_success "qbtcd initialized at $QBTCD_HOME"
}

# ========== SYSTEMD FUNCTIONS ==========

setup_qbtcd_systemd() {
    print_header "Setting up qbtcd systemd service"

    local service_file="/etc/systemd/system/qbtcd.service"
    local service_user
    local service_group
    service_user=$(whoami)
    service_group=$(id -gn "$service_user" 2>/dev/null)
    if [[ -z "$service_group" ]]; then
        print_error "Failed to resolve primary group for '$service_user'"
        return 1
    fi

    print_info "Using user: $service_user, group: $service_group"
    print_info "Creating systemd service file..."

    if $USE_COSMOVISOR; then
        print_info "Using cosmovisor to manage qbtcd..."
        sudo tee "$service_file" > /dev/null << EOF
[Unit]
Description=QBTC Daemon (via Cosmovisor)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${service_user}
Group=${service_group}
ExecStart=${INSTALL_DIR}/cosmovisor run start --home ${QBTCD_HOME}
Restart=always
RestartSec=10
LimitNOFILE=65535
Environment="DAEMON_NAME=qbtcd"
Environment="DAEMON_HOME=${QBTCD_HOME}"
Environment="DAEMON_ALLOW_DOWNLOAD_BINARIES=false"
Environment="DAEMON_RESTART_AFTER_UPGRADE=true"
Environment="UNSAFE_SKIP_BACKUP=true"

[Install]
WantedBy=multi-user.target
EOF
    else
        sudo tee "$service_file" > /dev/null << EOF
[Unit]
Description=QBTC Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${service_user}
Group=${service_group}
ExecStart=${INSTALL_DIR}/qbtcd start --home ${QBTCD_HOME}
Restart=always
RestartSec=10
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    fi

    print_info "Reloading systemd daemon..."
    sudo systemctl daemon-reload

    print_info "Enabling qbtcd service..."
    sudo systemctl enable qbtcd

    print_success "qbtcd systemd service created and enabled"
    SETUP_QBTCD_SERVICE=true
}

# ========== SUMMARY ==========

print_summary() {
    print_header "Installation Summary"

    echo "Installed binaries:"
    if $INSTALLED_QBTCD; then
        echo "  - qbtcd v${VERSION} -> ${INSTALL_DIR}/qbtcd"
    fi
    if $INSTALLED_COSMOVISOR; then
        echo "  - cosmovisor -> ${INSTALL_DIR}/cosmovisor"
    fi

    echo ""
    echo "Directories:"
    if [[ -d "$QBTCD_HOME" ]]; then
        echo "  - qbtcd home: $QBTCD_HOME"
    fi
    if $SETUP_QBTCD_SERVICE; then
        echo ""
        echo "Systemd services:"
        if $SETUP_QBTCD_SERVICE; then
            if $USE_COSMOVISOR; then
                echo "  - qbtcd.service (user: $(whoami), via cosmovisor)"
            else
                echo "  - qbtcd.service (user: $(whoami))"
            fi
        fi
    fi

    echo ""
    echo -e "${YELLOW}Next steps:${NC}"
    local step=1

    echo "  ${step}. Edit $QBTCD_HOME/config/app.toml: in [btc_reader] set bitcoin_host, bitcoin_port,"
    echo "     bitcoin_rpc_user, bitcoin_rpc_password and enable = true"
    ((step++))

    if $SETUP_QBTCD_SERVICE; then
        if $SETUP_QBTCD_SERVICE; then
            echo "  ${step}. Start qbtcd: sudo systemctl start qbtcd"
            ((step++))
        fi
        echo ""
        echo "Service management commands:"
        echo "  sudo systemctl status qbtcd            # Check status"
        echo "  sudo journalctl -u qbtcd -f            # View qbtcd logs"
    else
        echo "  ${step}. Start qbtcd: qbtcd start --home $QBTCD_HOME"
        ((step++))
    fi

    echo ""
    if $INSTALLED_QBTCD; then
        echo "Verify installation:"
        if $INSTALLED_QBTCD; then
            echo "  qbtcd version"
        fi
    fi
}

# ========== MAIN ==========

main() {
    parse_args "$@"

    print_header "QBTC Installation Script"
    print_info "Version: ${VERSION}"
    print_info "Architecture: ${ARCH}"
    echo ""

    check_dependencies

    # Install qbtcd
    if ask_yn "Install qbtcd?" "y"; then
        download_and_install_qbtcd
    else
        print_info "Skipping qbtcd installation."
    fi

    # Install cosmovisor (for chain upgrades)
    if $INSTALLED_QBTCD; then
        if ask_yn "Install cosmovisor? (manages chain upgrades)" "y"; then
            download_and_install_cosmovisor
            USE_COSMOVISOR=true
        fi
    fi

    # Initialize qbtcd config
    if $INSTALLED_QBTCD; then
        if ask_yn "Initialize qbtcd config?" "y"; then
            init_qbtcd

            # Setup cosmovisor directories after qbtcd init
            if $USE_COSMOVISOR; then
                setup_cosmovisor_directories
            fi
        fi
    fi

    # Setup systemd services
    if $INSTALLED_QBTCD; then
        if check_systemctl && ask_yn "Setup systemd services?" "y"; then
            if $INSTALLED_QBTCD; then
                if ask_yn "Create qbtcd systemd service?" "y"; then
                    setup_qbtcd_systemd
                fi
            fi

        fi
    fi

    print_summary
}

main "$@"
