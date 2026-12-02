#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
source tools/ring-deploy-common.sh
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
dry_run=0
prefix=ring-fixture
account=12345
tag_spec="Key=$prefix,Value=1"
origin_cert_arn=cert
protected_distribution=protected

refuses() {
    if ( "$@" ) >/dev/null 2>&1; then die "unexpected success in $1"; fi
}

refuses origin_rp 'https://wallet.example.com,http://localhost:3000' ''
[[ "$(origin_rp 'https://a.example.com,https://b.example.com' example.com)" == example.com ]]
[[ "$(origin_rp 'http://[::1]:3000' '')" == ::1 ]]
for value in '*' 'https://wallet.example.com,*' 'http://wallet.example.com' 'https://key@wallet.example.com' 'https://wallet.example.com/?key=test'; do
    refuses origin_rp "$value" ''
done
refuses origin_rp 'https://other.example.com' wallet.example.com

aws_() {
    case "$1 $2" in
        'cloudfront list-distributions') echo 'foreign protected own' ;;
        'cloudfront list-tags-for-resource') [[ "$4" == */own ]] && echo 1 || echo None ;;
        'cloudfront get-distribution-config')
            jq -cn --arg policy "$policy" '{DefaultCacheBehavior:{TargetOriginId:"origin"}, Origins:{Items:[
                {Id:"origin", DomainName:"origin.example.com", CustomOriginConfig:{OriginProtocolPolicy:$policy,HTTPSPort:8785,HTTPPort:8785}}]}}' ;;
        'cloudfront get-distribution') echo example.cloudfront.net ;;
        'elbv2 describe-listeners')
            jq -cn --arg p "$listener_protocol" '{Protocol:$p,Certificates:[{CertificateArn:"cert"}],DefaultActions:[{TargetGroupArn:"group"}]}' ;;
        'secretsmanager describe-secret') echo 'arn:stored' ;;
        'secretsmanager get-secret-value')
            jq -cn '{ARN:"arn:stored",VersionId:"fixture-version",SecretString:"https://devnet.example/?key=private-fixture"}' ;;
        'secretsmanager put-secret-value')
            [[ "$*" != *private-fixture* && "$*" == *file://* ]] || return 1
            printf 'arn:stored\tnew-version\n' ;;
        'ec2 describe-security-groups')
            [[ "$*" == *"Name=vpc-id,Values=vpc"* && "$*" == *"Name=tag:$prefix,Values=1"* ]] || return 1
            echo sg ;;
        'ec2 delete-security-group')
            if [[ ! -f "$work/sg-attempt" ]]; then
                touch "$work/sg-attempt"
                echo 'AWS (DependencyViolation)' >&2
                return 1
            fi
            [[ "$4" == sg ]] ;;
        *) return 1 ;;
    esac
}

[[ "$(own_distribution name)" == own ]]
policy=https-only
[[ "$(ensure_distribution name origin.example.com 8785 https-only)" == example.cloudfront.net ]]
refuses ensure_distribution name old.example.com 8785 https-only
policy=http-only
refuses ensure_distribution name origin.example.com 8785 https-only
listener_protocol=TLS
ensure_listener lb 8785 group
listener_protocol=TCP
refuses ensure_listener lb 8785 group
sleep() { :; }
delete_security_group sg-name vpc
[[ -f "$work/sg-attempt" ]]

rpc_genesis_matches() {
    [[ "$(cat "$1")" == "$expected_url" && "$2" == devnet ]]
}
expected_url='https://devnet.example/?key=private-fixture'
[[ "$(rpc_secret_ref fixture '' devnet)" == 'arn:stored:::fixture-version' ]]
refuses rpc_secret_ref fixture '' wrong-genesis
expected_url='https://new-devnet.example/?key=private-fixture'
[[ "$(rpc_secret_ref fixture "$expected_url" devnet)" == 'arn:stored:::new-version' ]]

(
    journal="$work/upgrade"
    source tools/ring-devnet-deploy.sh status --dry-run >/dev/null 2>&1
    dry_run=0
    unset RING_DEVNET_RPC_URL
    public_rpc=https://api.devnet.solana.com
    digest_fixture="sha256:$(printf '%064d' 1)"
    db_instance() { echo available; }
    publish() { :; }
    vpc_and_subnets() { echo 'vpc cidr subnets'; }
    ensure_lb_security_group() { echo "$2"; }
    reconcile_ingress() { echo "ingress $1" >> "$journal"; }
    rpc_genesis_matches() { [[ "$(<"$1")" == https://private.invalid/token ]]; }
    aws_() {
        case "$1 $2" in
            'ecr describe-images') echo "$digest_fixture" ;;
            'ecr get-login-password') echo password ;;
            'secretsmanager describe-secret') echo arn:stored ;;
            'secretsmanager get-secret-value')
                echo '{"ARN":"arn:stored","VersionId":"version","SecretString":"https://private.invalid/token"}' ;;
            'elbv2 describe-load-balancers') echo existing ;;
            'elbv2 set-security-groups') echo attach >> "$journal"; return 1 ;;
            *) echo "unexpected $1 $2" >> "$journal"; return 1 ;;
        esac
    }
    export journal photon_help fixture_image="$registry/$prefix-photon@$digest_fixture"
    export PATH="$work:$PATH"
    cat > "$work/docker" <<'DOCKER'
#!/usr/bin/env bash
set -eu
if [[ "$1" == login ]]; then cat >/dev/null; exit; fi
[[ "$*" == *"--entrypoint photon $fixture_image --help" ]]
echo probe >> "$journal"
echo "$photon_help"
DOCKER
    chmod +x "$work/docker"
    photon_help='--rpc-url <URL>'
    set +e
    (set -e; up) >"$work/preflight.log" 2>&1
    result=$?
    set -e
    [[ "$result" != 0 && "$(<"$journal")" == probe ]]
    grep -q 'needs PHOTON_RPC_URL' "$work/preflight.log"
    : > "$journal"
    photon_help='--rpc-url <URL> [env: PHOTON_RPC_URL=]'
    set +e
    (set -e; up) >"$work/preflight.log" 2>&1
    result=$?
    set -e
    [[ "$result" != 0 && "$(<"$journal")" == "$(printf '%s\n' probe "ingress $lb_public_security_group" attach)" ]]
)
