"""Real, retained P5 acceptance on the project Kind and local registry profile."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import socket
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'scripts')]
from app.admission import render
from app.attestation import issue, verify
from app.release_policy import load_policy
from p0_lab import local_docker
from p4_real import _INSTALL_HOSTS
from p5_cases import clone_fixture, prepare_case


def now():
    return datetime.now(timezone.utc)


class Lab:
    def __init__(self, *, cluster=None, profile=None):
        self.name = 'csle-p5-' + uuid.uuid4().hex[:10]
        self.run = ROOT / '.local/p5' / self.name
        self.run.mkdir(parents=True, mode=0o700)
        print('Private evidence directory:', self.run, file=sys.stderr, flush=True)
        self.index = 0
        self.outcomes = {}
        lock = json.loads((ROOT/'toolchain.lock.json').read_bytes())
        self.images = lock['images']
        self.source_path = 'csle-ci/alpine' if cluster else 'csle-p3/patched'
        self.digest = self.images['ci_release' if cluster else 'p3_patched']['linux_arm64_digest']
        binary = ROOT/'.tools/bin/cosign'
        with binary.open('rb') as stream:
            assert hashlib.file_digest(stream, 'sha256').hexdigest() == lock['profiles']['darwin-arm64']['cosign']['sha256']
        self.cosign_binary = binary
        config = ROOT/'.local/p0/source-clone/.local/p0/kubeconfig'
        if not config.exists():
            config = ROOT/'.local/p0/kubeconfig'
        self.kubectl = ['kubectl', '--kubeconfig', cluster['kubeconfig'] if cluster else config,
                        '--context', cluster['context'] if cluster else 'kind-csle-p0-cis']
        self.docker = local_docker()
        node = cluster['node'] if cluster else 'csle-p0-cis-control-plane'
        published = self.cmd([*self.docker, 'port', node, '6443/tcp']).stdout.strip()
        server = self.kube('config', 'view', '--minify', '-o', 'jsonpath={.clusters[0].cluster.server}').stdout
        assert published.startswith('127.0.0.1:') and server == 'https://' + published
        registry = profile['registry_container'] if profile else 'floci-aws-csle-p0-cis-ecr-registry'
        network = cluster['network'] if cluster else 'csle-p0-cis'
        address = self.cmd([*self.docker, 'inspect', registry, '--format',
                            '{{(index .NetworkSettings.Networks "' + network + '").IPAddress}}']).stdout.strip()
        if profile and address != profile['registry_ip']:
            raise ValueError('registry network identity changed')
        self.node_host = str(ipaddress.IPv4Address(address)) + ':5000'
        content = f'server = "http://{self.node_host}"\n[host."http://{self.node_host}"]\n  capabilities = ["pull", "resolve"]\n'
        self.cmd([*self.docker, 'exec', node, 'sh', '-c', _INSTALL_HOSTS, 'p5',
                  '/etc/containerd/certs.d/' + self.node_host, content])
        self.policy_path = ROOT/'policy/release-policy.json'
        self.policy = load_policy(self.policy_path)
        self.db = self.run/'evidence.sqlite3'
        self.trust_path = self.run/'trust.json'

    def cmd(self, args, obj=None, check=True, env=None):
        self.index += 1
        completed = subprocess.run([str(a) for a in args], input=json.dumps(obj) if obj else None,
                                   capture_output=True, text=True, timeout=120, env=env, cwd=self.run)
        with (self.run/'commands.jsonl').open('a') as log:
            print(json.dumps({'seq': self.index, 'argv': [str(x) for x in args], 'returncode': completed.returncode,
                              'observed_at': now().isoformat(), 'stderr': completed.stderr[:5000]}), file=log)
        if check and completed.returncode:
            raise RuntimeError(f'command {self.index} failed: {completed.stderr[:1600]}')
        return completed

    def kube(self, *args, **kwargs):
        return self.cmd([*self.kubectl, *args], **kwargs)

    def cosign(self, *args):
        return self.cmd([self.cosign_binary, *args], env={'HOME': str(self.run), 'DOCKER_CONFIG': str(self.run),
                        'COSIGN_PASSWORD': '', 'HTTP_PROXY': 'http://127.0.0.1:1',
                        'HTTPS_PROXY': 'http://127.0.0.1:1', 'NO_PROXY': '127.0.0.1'})

    def fixture(self, case):
        path = self.name + '/' + case
        repo = '127.0.0.1:15120/' + path
        base = 'http://127.0.0.1:15120/v2/' + path
        subject = clone_fixture(base, self.source_path, self.digest)
        return repo, repo + '@' + self.digest, self.node_host + '/' + path + '@' + self.digest, base, subject

    def pod(self, image):
        return {'apiVersion':'v1', 'kind':'Pod', 'metadata':{'namespace':self.name,'name':'probe'},
                'spec':{'restartPolicy':'Never', 'automountServiceAccountToken':False,
                        'securityContext':{'runAsNonRoot':True,'runAsUser':65534,'seccompProfile':{'type':'RuntimeDefault'}},
                        'containers':[{'name':'fixture','image':image,'imagePullPolicy':'Always','command':['sleep','7200'],
                                       'resources':{'limits':{'cpu':'50m','memory':'16Mi'}},
                                       'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,
                                                          'capabilities':{'drop':['ALL']}}}]}}

    def policy_for(self, node, trust, predicate):
        manifests = render(self.name, node, Path(trust['public_key']).read_text(), self.policy, trust, predicate)
        for manifest in manifests:
            self.kube('apply', '-f', '-', obj=manifest)
        return manifests

    def result(self, case, evidence):
        self.outcomes[case] = evidence
        (self.run/'cases.json').write_text(json.dumps(self.outcomes, indent=2))
        print(case, file=sys.stderr, flush=True)

    def probe(self, case, obj, reason=None):
        deadline = time.monotonic() + 35
        while True:
            res = self.kube('create', '--dry-run=server', '-f', '-', obj=obj, check=False)
            text = res.stderr
            if (reason is None and res.returncode == 0) or (
                    reason is not None and res.returncode == 1 and
                    (self.name in text or 'P5 reject:' in text) and any(marker in text for marker in reason)):
                self.result(case, {'exit_code':res.returncode,'observed_at':now().isoformat(),
                                   'response':text[:1600] if reason else res.stdout.strip()})
                return
            if time.monotonic() >= deadline:
                raise AssertionError(f'{case}: expected {reason}; got {res.returncode} {text}')
            time.sleep(.4)


def webhook_outage(lab, pod):
    """Test API-server failure behavior on an isolated clone of the active verifier route."""
    cfg = json.loads(lab.kube('get', 'validatingwebhookconfiguration', 'kyverno-resource-validating-webhook-cfg',
                              '-o', 'json').stdout)
    hooks = [x for x in cfg['webhooks'] if '/ivpol/' in x.get('clientConfig',{}).get('service',{}).get('path','')
             and lab.name in x['clientConfig']['service']['path']]
    assert len(hooks) == 1 and hooks[0]['failurePolicy'] == 'Fail', 'missing active fail-closed Kyverno route'
    clone = deepcopy(hooks[0])
    clone['name'] = lab.name + '.csle.test'
    clone['namespaceSelector'] = {'matchLabels':{'kubernetes.io/metadata.name':lab.name}}
    obj = {'apiVersion':'admissionregistration.k8s.io/v1','kind':'ValidatingWebhookConfiguration',
           'metadata':{'name':lab.name+'-outage'},'webhooks':[clone]}
    lab.kube('create', '-f', '-', obj=obj)
    lab.probe('verifier-route-healthy', pod)
    failed = deepcopy(obj)
    failed['webhooks'][0]['clientConfig']['service']['name'] = lab.name + '-absent'
    try:
        lab.kube('apply','-f','-',obj=failed)
        lab.probe('verifier-route-unavailable', pod, [f'service "{lab.name}-absent" not found'])
    finally:
        lab.kube('apply','-f','-',obj=obj)
    lab.probe('verifier-route-restored', pod)


def main():
    if not __debug__:
        raise RuntimeError('acceptance requires assertions')
    lab = Lab()
    lab.kube('create','-f','-',obj={'apiVersion':'v1','kind':'Namespace','metadata':{'name':lab.name,
             'labels':{'io.csle.scope':'p5'}}})
    for name in ('trusted','other'):
        lab.cosign('generate-key-pair','--output-key-prefix',lab.run/name)
        (lab.run/(name+'.key')).chmod(0o600)
    lab.cosign('signing-config','create','--no-default-fulcio','--no-default-oidc','--no-default-rekor',
               '--no-default-tsa','--out',lab.run/'signing.json')
    lab.cosign('trusted-root','create','--out',lab.run/'roots.json')
    public = lab.run/'trusted.pub'
    key = lab.run/'trusted.key'
    trust = {'schema_version':'1','policy_hash':lab.policy.policy_hash,'public_key':str(public),
             'signer_identity':'sha256:'+hashlib.sha256(public.read_bytes()).hexdigest(),
             'max_age_seconds':600,'active_assessment_id':str(uuid.uuid4())}
    lab.trust_path.write_text(json.dumps(trust))
    _, host, node, _, _ = lab.fixture('valid')
    # Neither a working key nor any prior database row substitutes for a new qualifying scan.
    changed_policy = json.loads(lab.policy_path.read_text())
    def rejected_issuer(label, ref, changes):
        policy_path = lab.run/(label+'-policy.json')
        policy_path.write_text(json.dumps(dict(changed_policy, **changes)))
        trust_path = lab.run/(label+'-trust.json')
        trust_path.write_text(json.dumps(dict(trust, policy_hash=load_policy(policy_path).policy_hash,
                                               active_assessment_id=str(uuid.uuid4()))))
        try:
            issue(ref, policy_path, lab.db, trust_path, key)
        except ValueError as error:
            if 'fresh authorized passing evaluation' not in str(error):
                raise
            lab.result(label, {'result':'issuance refused','reason':str(error)})
        else:
            raise AssertionError('issuer produced an approval for '+label)
    rejected_issuer('old-db-issuance',host,{'db_max_age_seconds':1})
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1',0))
        authority = '127.0.0.1:' + str(reserved.getsockname()[1])
        rejected_issuer('missing-scan-issuance',host.replace('127.0.0.1:15120',authority),
                        {'allowed_registries':[authority]})
    predicate = issue(host,lab.policy_path,lab.db,lab.trust_path,key)
    assert verify(host,lab.policy_path,lab.trust_path) == predicate
    rendered = subprocess.check_output([sys.executable, '-m', 'app', 'admission', 'render', host,
        '--node-image', node, '--namespace', lab.name, '--policy', lab.policy_path, '--trust', lab.trust_path],
        cwd=ROOT, timeout=120)
    for manifest in json.loads(rendered)['items']:
        lab.kube('apply', '-f', '-', obj=manifest)
    pod = lab.pod(node)
    def hardened_case(case, change, reason):
        obj = deepcopy(pod)
        change(obj['spec'],obj['spec']['containers'][0])
        lab.probe(case,obj,[reason])
    hardened_case('privileged-signed',lambda s,c:c['securityContext'].update(privileged=True, allowPrivilegeEscalation=True),'P5 reject: privileged')
    hardened_case('signed-host-network', lambda s,c:s.update(hostNetwork=True),'P5 reject: host namespaces')
    hardened_case('signed-host-path', lambda s,c:s.update(volumes=[{'name':'host','hostPath':{'path':'/tmp'}}]),
                  'P5 reject: hostPath')
    hardened_case('signed-root-uid', lambda s,c:c['securityContext'].update(runAsUser=0),'P5 reject: nonroot')
    hardened_case('signed-escalation', lambda s,c:c['securityContext'].update(allowPrivilegeEscalation=True),
                  'P5 reject: privilege escalation')
    def unsafe_init(spec, container):
        init = deepcopy(container)
        init['name'] = 'initializer'
        init['securityContext']['capabilities']['add'] = ['NET_RAW']
        spec['initContainers'] = [init]
    hardened_case('signed-init-capabilities', unsafe_init, 'P5 reject: capabilities')
    lab.probe('valid-dry-run',pod)
    live = deepcopy(pod)
    live['metadata']['name']='running'
    created=json.loads(lab.kube('create','-f','-','-o','json',obj=live).stdout)
    lab.kube('-n',lab.name,'wait','--for=condition=Ready','pod/running','--timeout=90s')
    def check_runtime(case):
        current=json.loads(lab.kube('-n',lab.name,'get','pod','running','-o','json').stdout)
        runtime=current['status']['containerStatuses'][0]['imageID']
        assert current['metadata']['uid']==created['metadata']['uid'] and current['status']['phase']=='Running'
        assert runtime.rpartition('@')[2] == lab.digest
        lab.result(case,{'uid':current['metadata']['uid'],'runtime':runtime})
    check_runtime('valid-runtime')
    webhook_outage(lab,pod)
    for case, reasons in [
        ('unsigned',['P5 reject: signature','no attestations','no matching attestations']),
        ('wrong-key',['P5 reject: signature','no matching attestations']),
        ('wrong-subject',['P5 reject: signature','no matching attestations']),
        ('modified-content',['P5 reject: signature','no matching attestations']),
        ('modified-signature',['P5 reject: signature','no matching attestations']),
        ('stale-policy',['P5 reject: approval']),('stale-scan',['P5 reject: scan freshness']),
        ('stale-db',['P5 reject: DB freshness']),('missing-scan',['P5 reject: scan freshness']),
        ('missing-db',['P5 reject: DB freshness']),('malformed-scan',['P5 reject: approval'])]:
        badhost,badnode=prepare_case(lab,case,predicate,key,lab.run/'other.key')
        try:
            verify(badhost,lab.policy_path,lab.trust_path)
        except (ValueError,RuntimeError):
            pass
        else:
            raise AssertionError('independent verifier accepted '+case)
        lab.policy_for(badnode,trust,predicate)
        lab.probe(case,lab.pod(badnode),reasons)
    unavailable=node.replace(lab.node_host,lab.node_host.split(':')[0]+':1')
    lab.policy_for(unavailable,trust,predicate)
    lab.probe('registry-unavailable',lab.pod(unavailable),['connection refused','connect: connection refused'])
    # New independent admin activation invalidates the earlier cryptographically valid approval.
    current_trust=dict(trust,active_assessment_id=str(uuid.uuid4()),max_age_seconds=40)
    lab.trust_path.write_text(json.dumps(current_trust))
    try:
        verify(host,lab.policy_path,lab.trust_path)
    except (ValueError,RuntimeError):
        pass
    else:
        raise AssertionError('prior assessment still active')
    expected=dict(predicate,assessment_id=current_trust['active_assessment_id'])
    lab.policy_for(node,current_trust,expected)
    lab.probe('revoked',pod,['P5 reject: approval'])
    check_runtime('running-after-revocation')
    renewed=issue(host,lab.policy_path,lab.db,lab.trust_path,key)
    assert verify(host,lab.policy_path,lab.trust_path)==renewed
    lab.policy_for(node,current_trust,renewed)
    lab.probe('renewed-before-expiry',pod)
    expires=datetime.fromisoformat(renewed['expires_at'].replace('Z','+00:00'))
    remaining=(expires-now()).total_seconds()
    assert 0 < remaining <= current_trust['max_age_seconds']
    time.sleep(remaining+.2)
    lab.probe('same-approval-expired',pod,['P5 reject: expiry'])
    try:
        verify(host,lab.policy_path,lab.trust_path)
    except (ValueError,RuntimeError):
        pass
    else:
        raise AssertionError('expired evidence verified')
    result={'revision':lab.cmd(['git','-C',ROOT,'rev-parse','HEAD']).stdout.strip(),
            'dirty_working_tree':bool(lab.cmd(['git','-C',ROOT,'status','--porcelain']).stdout),
            'namespace':lab.name,'digest':lab.digest,'policy_hash':lab.policy.policy_hash,
            'predicate':predicate,'renewed_assessment':renewed['assessment_id'],'cases':lab.outcomes}
    raw=json.dumps(result,indent=2,sort_keys=True)
    (lab.run/'result.json').write_text(raw+'\n')
    print(raw)


if __name__=='__main__':
    main()
