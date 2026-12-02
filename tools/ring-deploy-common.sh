#!/usr/bin/env bash

log() { printf '%s\n' "$*" >&2; }
die() { log "$*"; exit 1; }
absent() { [[ -z "$1" || "$1" == None ]]; }

origin_rp() {
    python3 -I - "$1" "$2" <<'PY'
import ipaddress
import sys
from urllib.parse import urlsplit

def ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None

hosts = []
for value in sys.argv[1].split(","):
    origin = urlsplit(value)
    host = origin.hostname
    if not host or origin.netloc.endswith(":") or not value.isascii() or any(c.isspace() or c in "*\\@%" for c in value):
        sys.exit("explicit browser origins are required")
    if origin.path not in ("", "/") or "?" in value or "#" in value:
        sys.exit("a browser origin contains only a scheme, host and port")
    try:
        origin.port
    except ValueError:
        sys.exit("invalid browser origin port")
    addr = ip(host)
    loopback = host == "localhost" or (addr is not None and addr.is_loopback)
    if origin.scheme != "https" and not (loopback and origin.scheme == "http"):
        sys.exit("browser origins require HTTPS outside loopback")
    hosts.append(host)

rp = sys.argv[2] or hosts[0]
if any(host != rp and (rp == "localhost" or ip(rp) or not host.endswith("." + rp)) for host in hosts):
    sys.exit("browser origin outside the WebAuthn RP id")
print(rp)
PY
}

# ECS reads the exact secret version checked against the genesis hash.
rpc_secret_ref() {
    local name="$1" supplied="$2" expected="$3" file="${work:?}/rpc-url" stored="$work/rpc-secret.json" arn version result
    shift 3
    arn="$(aws_ secretsmanager describe-secret --secret-id "$name" --query ARN --output text 2>/dev/null || true)"
    if ! absent "$arn"; then
        aws_ secretsmanager get-secret-value --secret-id "$arn" --output json > "$stored" || return 1
        jq -erj '.SecretString | select(type == "string" and length > 0)' "$stored" > "$file" || return 1
    fi
    if [[ -n "$supplied" ]] || absent "$arn"; then
        printf '%s' "${supplied:-https://api.devnet.solana.com}" > "$file"
    fi
    if [[ "${dry_run:?}" == 0 ]]; then
        rpc_genesis_matches "$file" "$expected" || return 1
        if (( $# )); then "$@" "$file" || return 1; fi
    fi
    if absent "$arn"; then
        result="$(aws_ secretsmanager create-secret --name "$name" --tags "${tag_spec:?}" \
            --secret-string "file://$file" --query '[ARN,VersionId]' --output text)" || return 1
    elif [[ -n "$supplied" ]] && ! jq -e --rawfile url "$file" '.SecretString == $url' "$stored" >/dev/null; then
        result="$(aws_ secretsmanager put-secret-value --secret-id "$arn" --secret-string "file://$file" \
            --query '[ARN,VersionId]' --output text)" || return 1
    else
        result="$(jq -er '[.ARN,.VersionId] | @tsv' "$stored")" || return 1
    fi
    if (( dry_run )); then
        echo "dry-run-$name:::dry-run-version"
        return
    fi
    read -r arn version <<< "$result"
    [[ -n "$arn" && -n "$version" ]] || die "missing RPC secret version"
    printf '%s:::%s\n' "$arn" "$version"
}

rpc_genesis_matches() {
    python3 -I - "$1" "$2" <<'PY'
import http.client
import ipaddress
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None

try:
    url = Path(sys.argv[1]).read_text()
    request = urllib.request.Request(url, b'{"jsonrpc":"2.0","id":1,"method":"getGenesisHash"}',
                                     {"Content-Type": "application/json"})
    if request.type != "https":
        host = urllib.parse.urlsplit(url).hostname
        if request.type != "http" or (host != "localhost" and not ipaddress.ip_address(host).is_loopback):
            raise ValueError()
    with urllib.request.build_opener(NoRedirect).open(request, timeout=15) as response:
        genesis = json.loads(response.read(4097))["result"]
except (http.client.HTTPException, KeyError, OSError, TypeError, ValueError):
    sys.exit("cannot read genesis from configured RPC")
if genesis != sys.argv[2]:
    sys.exit("configured RPC genesis differs from deployment genesis")
PY
}

ensure_listener() {
    local lb="$1" port="$2" group="$3" protocol=TCP listener
    local certificates=()
    if [[ -n "$origin_cert_arn" ]]; then
        protocol=TLS
        certificates=(--certificates "CertificateArn=$origin_cert_arn")
    fi
    listener="$(aws_ elbv2 describe-listeners --load-balancer-arn "$lb" \
        --query "Listeners[?Port==\`$port\`] | [0]" --output json)" || return 1
    if [[ "$listener" == null ]] || (( dry_run )); then
        aws_ elbv2 create-listener --load-balancer-arn "$lb" --port "$port" --protocol "$protocol" \
            ${certificates[@]+"${certificates[@]}"} --default-actions "Type=forward,TargetGroupArn=$group" --tags "$tag_spec" >/dev/null
    else
        jq -e --arg protocol "$protocol" --arg cert "$origin_cert_arn" --arg group "$group" '
            .Protocol == $protocol and .DefaultActions[0].TargetGroupArn == $group and
            ($protocol == "TCP" or .Certificates[0].CertificateArn == $cert)' <<< "$listener" >/dev/null \
            || die "listener on port $port has another protocol, certificate or target group"
    fi
}

deployment_vpc() {
    if [[ -n "$1" ]]; then
        echo "$1"
    else
        aws_ ec2 describe-vpcs --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text
    fi
}

security_group_id() {
    aws_ ec2 describe-security-groups --filters "Name=vpc-id,Values=$2" "Name=group-name,Values=$1" \
        "Name=tag:${prefix:?},Values=1" --query 'SecurityGroups[0].GroupId' --output text
}

delete_security_group() {
    local name="$1" vpc="$2" id attempt
    id="$(security_group_id "$name" "$vpc")" || return 1
    absent "$id" && return 0
    for (( attempt=1; attempt<=12; attempt++ )); do
        if aws_ ec2 delete-security-group --group-id "$id" 2>"$work/delete-sg.err"; then return 0; fi
        if ! grep -q '(DependencyViolation)' "$work/delete-sg.err"; then
            cat "$work/delete-sg.err" >&2
            return 1
        fi
        (( attempt == 12 )) || sleep 10
    done
    die "security group $id is still in use"
}

own_distribution() {
    local name="$1" id tagged candidates
    candidates="$(aws_ cloudfront list-distributions --query "DistributionList.Items[?Comment=='$name'].Id" --output text)" || return 1
    for id in $candidates; do
        [[ "$id" != None && "$id" != "${protected_distribution:-}" ]] || continue
        tagged="$(aws_ cloudfront list-tags-for-resource --resource "arn:aws:cloudfront::${account:?}:distribution/$id" \
            --query "Tags.Items[?Key=='$prefix'].Value | [0]" --output text)" || return 1
        [[ "$tagged" == 1 ]] && { echo "$id"; return; }
    done
    return 0
}

ensure_distribution() {
    local name="$1" origin="$2" origin_port="$3" origin_policy="$4"
    local id http_port="$origin_port" https_port=443
    if [[ "$origin_policy" == https-only ]]; then
        http_port=80
        https_port="$origin_port"
    fi
    id="$(own_distribution "$name")" || return 1
    if absent "$id"; then
        id="$(aws_ cloudfront create-distribution-with-tags --distribution-config-with-tags "$(jq -n \
            --arg name "$name" --arg reference "$name-$(date +%s)" --arg origin "$origin" \
            --argjson http_port "$http_port" --argjson https_port "$https_port" \
            --arg origin_policy "$origin_policy" --arg key "$prefix" '{
            DistributionConfig: {CallerReference: $reference, Comment: $name, Enabled: true, HttpVersion: "http2",
                PriceClass: "PriceClass_100",
                Origins: {Quantity: 1, Items: [{Id: "origin", DomainName: $origin,
                    CustomOriginConfig: {HTTPPort: $http_port, HTTPSPort: $https_port, OriginProtocolPolicy: $origin_policy,
                        OriginReadTimeout: 60, OriginKeepaliveTimeout: 5,
                        OriginSslProtocols: {Quantity: 1, Items: ["TLSv1.2"]}}}]},
                DefaultCacheBehavior: {TargetOriginId: "origin", ViewerProtocolPolicy: "redirect-to-https",
                    AllowedMethods: {Quantity: 7, Items: ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"],
                        CachedMethods: {Quantity: 2, Items: ["GET", "HEAD"]}},
                    CachePolicyId: "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",
                    OriginRequestPolicyId: "b689b0a8-53d0-40ab-baf2-68738e2966ac", Compress: true}},
            Tags: {Items: [{Key: $key, Value: "1"}]}}')" --query 'Distribution.Id' --output text)" || return 1
    else
        aws_ cloudfront get-distribution-config --id "$id" --query DistributionConfig --output json |
            jq -e --arg host "$origin" --arg policy "$origin_policy" --argjson port "$origin_port" '
                . as $config | .Origins.Items | length == 1 and
                (.[0] | .Id == $config.DefaultCacheBehavior.TargetOriginId and .DomainName == $host and
                 (.CustomOriginConfig | .OriginProtocolPolicy == $policy and
                  (if $policy == "https-only" then .HTTPSPort else .HTTPPort end) == $port))' >/dev/null \
            || die "CloudFront origin for $name differs from the requested endpoint"
    fi
    aws_ cloudfront get-distribution --id "$id" --query 'Distribution.DomainName' --output text
}

distribution_url() {
    local id host
    id="$(own_distribution "$1")" || return 1
    absent "$id" && { echo "-"; return; }
    host="$(aws_ cloudfront get-distribution --id "$id" --query 'Distribution.DomainName' --output text)"
    absent "$host" && echo "-" || echo "https://$host"
}
