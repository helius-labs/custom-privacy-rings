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

common_journal="$work/common.log"
dist_host="origin.example.com"
dist_policy="https-only"
dist_http_port=80
dist_https_port=8785
dist_viewer_policy="redirect-to-https"
dist_ssl_items='["TLSv1.2"]'
dist_target_id="origin"
listener_state="exists"
listener_protocol="TLS"
listener_cert="cert"
listener_ssl_policy="ELBSecurityPolicy-TLS13-1-2-2021-06"
listener_group="group"

aws_() {
    case "$1 $2" in
        'cloudfront list-distributions') echo 'foreign protected own' ;;
        'cloudfront list-tags-for-resource') [[ "$4" == */own ]] && echo 1 || echo None ;;
        'cloudfront get-distribution-config')
            jq -cn --arg host "$dist_host" --arg policy "$dist_policy" \
                --argjson http_port "$dist_http_port" --argjson https_port "$dist_https_port" \
                --arg viewer "$dist_viewer_policy" --argjson ssl "$dist_ssl_items" --arg target "$dist_target_id" '
                {ETag: "etag-fixture", DistributionConfig: {
                    DefaultCacheBehavior: {TargetOriginId: $target, ViewerProtocolPolicy: $viewer},
                    Origins: {Items: [{Id: "origin", DomainName: $host, CustomOriginConfig: {
                        OriginProtocolPolicy: $policy, HTTPPort: $http_port, HTTPSPort: $https_port,
                        OriginSslProtocols: {Quantity: ($ssl | length), Items: $ssl}}}]}}}' ;;
        'cloudfront update-distribution')
            local if_match="" cfg=""
            shift 2
            while [[ $# -gt 0 ]]; do
                case "$1" in
                    --if-match) if_match="$2"; shift 2 ;;
                    --distribution-config) cfg="${2#file://}"; shift 2 ;;
                    *) shift ;;
                esac
            done
            [[ "$if_match" == etag-fixture && -f "$cfg" ]] || return 1
            jq -c '{viewer: .DefaultCacheBehavior.ViewerProtocolPolicy,
                    host: .Origins.Items[0].DomainName,
                    policy: .Origins.Items[0].CustomOriginConfig.OriginProtocolPolicy,
                    http: .Origins.Items[0].CustomOriginConfig.HTTPPort,
                    https: .Origins.Items[0].CustomOriginConfig.HTTPSPort,
                    ssl: .Origins.Items[0].CustomOriginConfig.OriginSslProtocols}' "$cfg" >> "$common_journal" ;;
        'cloudfront get-distribution') echo example.cloudfront.net ;;
        'elbv2 describe-listeners')
            if [[ "$listener_state" == null ]]; then
                echo null
            else
                jq -cn --arg p "$listener_protocol" --arg cert "$listener_cert" \
                    --arg policy "$listener_ssl_policy" --arg group "$listener_group" \
                    '{ListenerArn: "arn:listener", Protocol: $p, SslPolicy: $policy,
                      Certificates: [{CertificateArn: $cert}],
                      DefaultActions: [{TargetGroupArn: $group}]}'
            fi ;;
        'elbv2 create-listener')
            printf 'create-listener %s\n' "$*" >> "$common_journal" ;;
        'elbv2 modify-listener')
            printf 'modify-listener %s\n' "$*" >> "$common_journal" ;;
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
: > "$common_journal"
[[ "$(ensure_distribution name origin.example.com 8785 https-only)" == example.cloudfront.net ]]
[[ ! -s "$common_journal" ]]

[[ "$(ensure_distribution name new.example.com 8785 https-only)" == example.cloudfront.net ]]
grep -q '"host":"new.example.com"' "$common_journal"

: > "$common_journal"
dist_policy="http-only"
dist_http_port=8785
dist_https_port=443
dist_viewer_policy="allow-all"
dist_ssl_items='["TLSv1"]'
[[ "$(ensure_distribution name origin.example.com 8785 https-only)" == example.cloudfront.net ]]
grep -q '"viewer":"redirect-to-https"' "$common_journal"
grep -q '"policy":"https-only"' "$common_journal"
grep -q '"http":80,"https":8785' "$common_journal"
grep -q '"Items":\["TLSv1.2"\]' "$common_journal"

dist_policy="https-only"
dist_http_port=80
dist_https_port=8785
dist_viewer_policy="redirect-to-https"
dist_ssl_items='["TLSv1.2"]'
refuses ensure_distribution name origin.example.com 8785 http-only
dist_target_id="other"
refuses ensure_distribution name origin.example.com 8785 https-only
dist_target_id="origin"

: > "$common_journal"
listener_state=null
ensure_listener lb 8785 group
grep -q -- '--protocol TLS --ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06 --certificates CertificateArn=cert' "$common_journal"

: > "$common_journal"
listener_state=exists
listener_protocol=TLS
listener_cert=cert
listener_ssl_policy="ELBSecurityPolicy-TLS13-1-2-2021-06"
ensure_listener lb 8785 group
[[ ! -s "$common_journal" ]]

listener_cert=old-cert
ensure_listener lb 8785 group
grep -q -- 'modify-listener .*--listener-arn arn:listener --protocol TLS --ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06 --certificates CertificateArn=cert' "$common_journal"

: > "$common_journal"
listener_cert=cert
listener_ssl_policy="ELBSecurityPolicy-2016-08"
ensure_listener lb 8785 group
grep -q -- 'modify-listener .*--ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06' "$common_journal"

: > "$common_journal"
listener_protocol=TCP
listener_ssl_policy=""
ensure_listener lb 8785 group
grep -q -- 'modify-listener .*--protocol TLS --ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06 --certificates CertificateArn=cert' "$common_journal"

listener_protocol=TLS
listener_ssl_policy="ELBSecurityPolicy-TLS13-1-2-2021-06"
(origin_cert_arn=""; refuses ensure_listener lb 8785 group)
listener_group=other-group
refuses ensure_listener lb 8785 group
listener_group=group

(
    sleep() { :; }
    delete_security_group sg-name vpc
)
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

    : > "$journal"
    security_group_id() { echo sg-existing-db; }
    reconcile_ingress() { printf 'reconcile %s %s\n' "$1" "$2" >> "$journal"; }
    [[ "$(ensure_db_security_group vpc-1 sg-task)" == sg-existing-db ]]
    grep -q 'reconcile sg-existing-db .*"FromPort":5432.*"GroupId":"sg-task"' "$journal"

    : > "$journal"
    custody='{"service":{"key_arn":"k1"},"storage_authority":{"key_arn":"k2"},"co_signer":{"key_arn":"k3"},"fee_payer":{"key_arn":"k4"},"enrollment_applier":{"key_arn":"k5"},"auditor":{"key_arn":"k6"},"grant_rows":{"key_arn":"k6"}}'
    aws_() {
        case "$1 $2" in
            'iam get-role') echo "arn:aws:iam::$account:role/$4" ;;
            'iam update-assume-role-policy')
                local r="" doc=""
                shift 2
                while [[ $# -gt 0 ]]; do
                    case "$1" in
                        --role-name) r="$2"; shift 2 ;;
                        --policy-document) doc="$2"; shift 2 ;;
                        *) shift ;;
                    esac
                done
                jq -e --arg acct "$account" --arg src "arn:aws:ecs:$region:$account:*" '
                    .Statement[0].Condition.StringEquals["aws:SourceAccount"] == $acct and
                    .Statement[0].Condition.ArnLike["aws:SourceArn"] == $src' <<< "$doc" >/dev/null || return 1
                echo "trust $r" >> "$journal" ;;
            'iam attach-role-policy' | 'iam put-role-policy') : ;;
            *) return 1 ;;
        esac
    }
    ensure_roles
    [[ "$(<"$journal")" == "$(printf 'trust %s\ntrust %s' "$role" "$task_role")" ]]
)

(
    dry_log="$work/devnet-tls-dry.log"
    RING_DEVNET_PHOTON_START_SLOT=1 \
    RING_DEVNET_ORIGIN_CERT_ARN="arn:aws:acm:eu-north-1:000000000000:certificate/fixture" \
    RING_DEVNET_ORIGIN_DOMAIN="origin.example.com" \
    tools/ring-devnet-deploy.sh up --dry-run >"$dry_log" 2>&1
    grep -q 'TLS origin: point origin.example.com (CNAME/ALIAS) -> ' "$dry_log"
    grep -q -- '--ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06' "$dry_log"
    grep -q 'GOTRACEBACK' "$dry_log"
    grep -q 'readonlyRootFilesystem' "$dry_log"
    grep -q 'aws:SourceAccount' "$dry_log"
    core_hits="$(grep -o '"softLimit": 0' "$dry_log" | wc -l | tr -d ' ')"
    [[ "$core_hits" -ge 5 ]]
)

(
    wait_journal="$work/tls-wait.log"
    source tools/ring-devnet-deploy.sh status --dry-run >/dev/null 2>&1
    dry_run=0
    skip_wait=0
    origin_cert_arn="arn:aws:acm:eu-north-1:000000000000:certificate/fixture"
    RING_DEVNET_ORIGIN_DOMAIN="unresolvable.example.invalid"
    RING_DEVNET_PHOTON_START_SLOT=1
    public_rpc=https://api.devnet.solana.com
    db_instance() { echo available; }
    publish() { :; }
    rpc_secret_ref() { echo 'arn:rpc:::v1'; }
    vpc_and_subnets() { echo 'vpc-1 172.31.0.0/16 subnet-a,subnet-b'; }
    ensure_lb_security_group() { echo "$2"; }
    ensure_load_balancer() { echo 'nlb-fresh.elb.eu-north-1.amazonaws.com'; }
    cloudfront_prefix_list() { echo 'pl-cf'; }
    reconcile_ingress() { :; }
    ensure_distribution() { echo 'cf.cloudfront.net'; }
    ensure_security_group() { echo 'sg-task'; }
    ensure_db_security_group() { echo 'sg-db'; }
    ensure_custody() { custody='{}'; }
    ensure_roles() { role_arn='arn:role'; task_role_arn='arn:task-role'; }
    secret_arn() { echo "arn:secret:$1"; }
    ensure_password_secret() { echo "arn:pw:$1"; }
    create_database() { :; }
    database_host() { echo "$1.db.internal"; }
    run_migration() { :; }
    register_task() { echo "td-$1"; }
    ensure_service() { :; }
    origin_domain_ready() { return 1; }
    status() { echo status-ok >> "$wait_journal"; }
    aws_() {
        case "$1 $2" in
            'ecr describe-images') printf 'sha256:%064d\n' 1 ;;
            'logs describe-log-groups') echo "$log_group" ;;
            'ecs describe-clusters') echo "$cluster" ;;
            'rds describe-db-subnet-groups') echo "$db_subnet_group" ;;
            'ecs wait') echo "WAIT_CALLED" >> "$wait_journal"; return 1 ;;
            *) return 1 ;;
        esac
    }
    up >"$work/bootstrap.out" 2>"$work/bootstrap.err"
    grep -q 'TLS origin: point unresolvable.example.invalid (CNAME/ALIAS) -> nlb-fresh.elb.eu-north-1.amazonaws.com' "$work/bootstrap.err"
    grep -q 'skipping services-stable wait' "$work/bootstrap.err"
    ! grep -q 'WAIT_CALLED' "$wait_journal"
    grep -q 'status-ok' "$wait_journal"
)

(
    fake_repo="$work/fake-repo"
    fake_bin="$work/fake-bin"
    rt_journal="$work/rings-test.log"
    mkdir -p "$fake_repo/tools" "$fake_repo/zolana/tools" "$fake_bin"
    cat > "$fake_repo/tools/ring-deploy-common.sh" <<COMMON
source "$PWD/tools/ring-deploy-common.sh"
rpc_genesis_matches() { [[ "\$(cat "\$1")" == "https://rpc.example.invalid" && "\$2" == "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d" ]]; }
COMMON

    cat > "$fake_repo/zolana/tools/publish-image.sh" <<'PUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'publish region=%s registry=%s args=%s\n' "${AWS_REGION:-}" "${ZOLANA_ECR_REGISTRY:-}" "$*" >> "$RT_JOURNAL"
PUB
    chmod +x "$fake_repo/zolana/tools/publish-image.sh"

    cat > "$fake_bin/git" <<'GIT'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
    'rev-parse --show-toplevel') echo "$FAKE_REPO" ;;
    'rev-parse HEAD') echo '0123456789abcdef0123456789abcdef01234567' ;;
    'rev-parse --abbrev-ref HEAD') echo 'test-branch' ;;
    *) exec /usr/bin/git "$@" ;;
esac
GIT
    chmod +x "$fake_bin/git"

    cat > "$fake_bin/aws" <<'AWS'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == --region ]]; then
    shift 2
fi
svc="${1:-}"
cmd="${2:-}"
shift 2 || true
case "$svc $cmd" in
    'sts get-caller-identity') echo '999888777666' ;;
    'ssm get-parameter')
        jq -cn '{genesis:"5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
            custody:{service:{key_arn:"arn:aws:kms:us-west-2:999888777666:key/00000000-0000-0000-0000-000000000001",address:"11111111111111111111111111111111"},
                     auditor:{key_arn:"arn:aws:kms:us-west-2:999888777666:key/00000000-0000-0000-0000-000000000002",ciphertext:"AAAA"}}}' ;;
    'secretsmanager describe-secret')
        if [[ "${RT_MODE:-}" == down ]]; then echo 'arn:aws:secretsmanager:us-west-2:999888777666:secret:zolana-rings-kms-test/solana-rpc-url'; else echo None; fi ;;
    'secretsmanager create-secret')
        printf 'arn:aws:secretsmanager:us-west-2:999888777666:secret:rpc\tv1\n' ;;
    'secretsmanager delete-secret')
        printf 'delete-secret %s\n' "$*" >> "$RT_JOURNAL" ;;
    'ecr describe-repositories') exit 0 ;;
    'ecr describe-images') exit 1 ;;
    'ec2 describe-vpcs')
        if [[ " $* " == *CidrBlock* ]]; then printf 'vpc-1\t10.0.0.0/16\n'; else echo vpc-1; fi ;;
    'ec2 describe-subnets') printf 'subnet-a\tsubnet-b\n' ;;
    'ec2 describe-managed-prefix-lists') echo 'pl-cf' ;;
    'ec2 describe-security-groups')
        if [[ " $* " == *IpPermissions* ]]; then
            cat "$RT_SG_FILE"
        elif [[ "${RT_MODE:-}" == down ]]; then
            echo None
        else
            echo sg-1
        fi ;;
    'ec2 revoke-security-group-ingress') echo '[]' > "$RT_SG_FILE" ;;
    'ec2 authorize-security-group-ingress')
        while [[ $# -gt 0 ]]; do
            if [[ "$1" == --ip-permissions ]]; then printf '%s' "$2" > "$RT_SG_FILE"; break; fi
            shift
        done ;;
    'elbv2 describe-load-balancers')
        if [[ "${RT_MODE:-}" == down ]]; then echo None
        elif [[ " $* " == *DNSName* ]]; then echo 'nlb.elb.us-west-2.amazonaws.com'
        else echo None; fi ;;
    'elbv2 create-load-balancer') echo 'arn:lb' ;;
    'elbv2 modify-load-balancer-attributes' | 'elbv2 modify-target-group-attributes') : ;;
    'elbv2 describe-target-groups')
        if [[ "${RT_MODE:-}" == down ]]; then
            if [[ " $* " == *zolana-rings-kms-test-prover* ]]; then exit 1; fi
            echo 'arn:tg:ring-rpc'
        else
            echo 'arn:tg'
        fi ;;
    'elbv2 delete-target-group')
        printf 'delete-tg %s\n' "$*" >> "$RT_JOURNAL" ;;
    'elbv2 describe-listeners') echo null ;;
    'elbv2 create-listener')
        printf 'create-listener %s\n' "$*" >> "$RT_JOURNAL" ;;
    'cloudfront list-distributions') echo '' ;;
    'cloudfront create-distribution-with-tags')
        while [[ $# -gt 0 ]]; do
            if [[ "$1" == --distribution-config-with-tags ]]; then
                jq -c '{comment: .DistributionConfig.Comment, origin: .DistributionConfig.Origins.Items[0].DomainName,
                        policy: .DistributionConfig.Origins.Items[0].CustomOriginConfig.OriginProtocolPolicy,
                        httpsPort: .DistributionConfig.Origins.Items[0].CustomOriginConfig.HTTPSPort}' <<< "$2" >> "$RT_JOURNAL"
                break
            fi
            shift
        done
        echo 'dist-1' ;;
    'cloudfront get-distribution') echo 'd1.cloudfront.net' ;;
    'iam get-role')
        if [[ "${RT_MODE:-}" == down ]]; then exit 0; fi
        echo 'arn:aws:iam::999888777666:role/test' ;;
    'iam update-assume-role-policy')
        printf 'update-trust %s\n' "$*" >> "$RT_JOURNAL" ;;
    'iam attach-role-policy' | 'iam put-role-policy' | 'iam delete-role-policy') : ;;
    'iam detach-role-policy')
        printf 'detach-fail\n' >> "$RT_JOURNAL"
        exit 1 ;;
    'iam delete-role')
        printf 'delete-role %s\n' "$*" >> "$RT_JOURNAL" ;;
    'logs describe-log-groups') echo '/zolana-rings-kms-test' ;;
    'logs delete-log-group') : ;;
    'ecs describe-clusters') echo 'zolana-rings-kms-test' ;;
    'ecs register-task-definition')
        while [[ $# -gt 0 ]]; do
            if [[ "$1" == --container-definitions ]]; then
                jq -c '.[] | select(.name == "ring-rpc") | .environment[] | select(.name == "RING_RPC_INDEXER_URL")' <<< "$2" >> "$RT_JOURNAL" || true
                break
            fi
            shift
        done
        echo 'arn:td' ;;
    'ecs describe-services') echo 'INACTIVE' ;;
    'ecs create-service' | 'ecs wait' | 'ecs delete-cluster') : ;;
    'ecs list-task-definitions' | 'ecs list-tasks') echo '' ;;
    *) echo "unexpected aws $svc $cmd $*" >&2; exit 1 ;;
esac
AWS
    chmod +x "$fake_bin/aws"

    export FAKE_REPO="$fake_repo" RT_JOURNAL="$rt_journal" RT_SG_FILE="$work/rt-sg.json"
    echo '[]' > "$RT_SG_FILE"
    : > "$rt_journal"

    RT_MODE=up \
    PATH="$fake_bin:$PATH" \
    AWS_REGION="us-west-2" \
    RINGS_TEST_ORIGINS="https://wallet.example.com" \
    RINGS_TEST_INDEXER_URL="http://indexer.example.com:8784" \
    RINGS_TEST_SOLANA_RPC_URL="https://rpc.example.invalid" \
    RINGS_TEST_ORIGIN_CERT_ARN="arn:aws:acm:us-west-2:999888777666:certificate/fixture" \
    RINGS_TEST_ORIGIN_DOMAIN="origin.example.com" \
    bash "$PWD/tools/rings-test-deploy.sh" up >"$work/rt-up.out" 2>"$work/rt-up.err" \
        || { cat "$work/rt-up.err" >&2; exit 1; }

    grep -q 'publish region=us-west-2 registry=999888777666.dkr.ecr.us-west-2.amazonaws.com args=ring-prover ' "$rt_journal"
    grep -q 'publish region=us-west-2 registry=999888777666.dkr.ecr.us-west-2.amazonaws.com args=ring-rpc ' "$rt_journal"
    grep -q -- 'create-listener .*--ssl-policy ELBSecurityPolicy-TLS13-1-2-2021-06' "$rt_journal"
    grep -q '{"comment":"zolana-rings-kms-test-indexer","origin":"indexer.example.com","policy":"https-only","httpsPort":8784}' "$rt_journal"
    grep -q '{"name":"RING_RPC_INDEXER_URL","value":"https://indexer.example.com:8784"}' "$rt_journal"
    grep -q 'TLS origin: point origin.example.com (CNAME/ALIAS) -> nlb.elb.us-west-2.amazonaws.com' "$work/rt-up.err"

    : > "$rt_journal"
    RT_MODE=down \
    PATH="$fake_bin:$PATH" \
    AWS_REGION="us-west-2" \
    bash "$PWD/tools/rings-test-deploy.sh" down >"$work/rt-down.out" 2>"$work/rt-down.err" \
        || { cat "$work/rt-down.err" >&2; exit 1; }

    grep -q 'delete-tg --target-group-arn arn:tg:ring-rpc' "$rt_journal"
    grep -q 'delete-secret --secret-id arn:aws:secretsmanager:us-west-2:999888777666:secret:zolana-rings-kms-test/solana-rpc-url --force-delete-without-recovery' "$rt_journal"
    grep -q 'detach-fail' "$rt_journal"
    grep -q 'delete-role --role-name zolana-rings-kms-test-exec' "$rt_journal"
)
