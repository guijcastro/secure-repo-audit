#!/usr/bin/env python3
"""Validate a local audit report against independently retained plan/decisions.
No network, target imports, target execution, or automatic dependency install.
Exit 0: consistent report (possibly INCOMPLETE); 1: invalid; 2: input/runtime error.
"""
import argparse
import collections
import copy
import datetime as dt
import hashlib
import json
import math
import pathlib
import sys

if sys.version_info < (3, 11):
    sys.exit("UNAVAILABLE: Python 3.11 or newer required.")

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:
    sys.exit('UNAVAILABLE: trusted environment requires jsonschema (Draft 2020-12).')

ROOT = pathlib.Path(__file__).resolve().parent
VERSION = '4.3.0'
MIN_CONTROLS = frozenset(('process_isolation','unprivileged_user','host_credentials_blocked',
    'filesystem_isolation','network_isolation','resource_limits','process_tree_kill',
    'test_isolation_cleanup','preflight'))
LOCAL = frozenset(('local_static','local_dynamic','local_configuration','local_dependency'))
NEG = frozenset(('not_detected','refuted'))
DONE = NEG | {'confirmed'}
PROHIBITED_CWE = {'CWE-264','CWE-275'}
MAX_BYTES = 128 * 1024 * 1024

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical_hash(obj):
    return sha(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"))

def load(path):
    def unique(pairs):
        d = {}
        for k,v in pairs:
            if k in d: raise ValueError('duplicate JSON key')
            d[k] = v
        return d
    with pathlib.Path(path).open('rb') as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES: raise ValueError('input exceeds limit')
    def bad_constant(_): raise ValueError('non-finite JSON number')
    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError('non-finite JSON number')
        return number
    return json.loads(raw, object_pairs_hook=unique, parse_constant=bad_constant,
                      parse_float=finite_float), sha(raw)

def schema_errors(doc, name):
    schema,_ = load(ROOT/name)
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    # Never echo raw input values in errors (may contain secrets).
    return [f'{name}: /{"/".join(map(str,e.absolute_path))} violates {e.validator}'
            for e in validator.iter_errors(doc)]

def time(s):
    value = dt.datetime.fromisoformat(s[:-1] + '+00:00' if s[-1:] in ('Z', 'z') else s)
    if value.tzinfo is None:
        raise ValueError('timestamp requires timezone')
    return value

def verify_catalog(catalog, root=ROOT):
    """Verify the packaged reference bytes; not a signature or remote attestation."""
    root = pathlib.Path(root).resolve()
    checks = catalog['checks']
    known = {row['id']: row['canonical_id'] for row in checks}
    errors = []
    if len(checks) != 471 or len(known) != 471 or len(set(known.values())) != 470:
        errors.append('catalog check counts or IDs inconsistent')
    if any(known.get(c) != c for c in known.values()):
        errors.append('catalog canonical IDs inconsistent')
    refs = catalog['reference_files']
    if len(refs) != 21 or any(row['reference'] not in refs for row in checks):
        errors.append('catalog reference mapping incomplete')
    for relative, digest in refs.items():
        path = root / relative
        try:
            if (not relative.startswith('references/') or pathlib.Path(relative).is_absolute()
                    or not path.resolve().is_relative_to(root / 'references')
                    or path.is_symlink() or not path.is_file()):
                errors.append('invalid packaged reference path')
                continue
            _, actual = load_bytes(path)
            if actual != digest:
                errors.append('packaged reference hash mismatch: ' + relative)
        except OSError:
            errors.append('packaged reference unavailable')
    try:
        library_path = root / 'oracle-library.json'
        if library_path.is_symlink() or not library_path.is_file():
            raise ValueError('invalid library')
        library, digest = load(library_path)
        if digest != catalog['oracle_library_sha256'] or library['version'] != VERSION:
            errors.append('oracle library hash/version mismatch')
        for row in checks:
            expected = [k for k,t in library['templates'].items() if row['canonical_id'] in t['candidate_check_ids']]
            if row['oracle_template_candidates'] != expected:
                errors.append('oracle template mapping inconsistent')
        if any(not set(t['candidate_check_ids']) <= set(known) for t in library['templates'].values()):
            errors.append('unknown template candidate')
    except (OSError, ValueError, KeyError, TypeError):
        errors.append('oracle library unavailable or invalid')
    return errors


def trust_review_hash(trust, snapshot, evidence):
    """Bind the classification, rationale and exact redacted evidence records."""
    return canonical_hash({
        'snapshot_sha256': snapshot,
        'initial_repo_trust': trust['initial_repo_trust'],
        'repo_trust': trust['repo_trust'],
        'rationale': trust['rationale'],
        'evidence': [evidence[i] for i in sorted(trust['trust_review_evidence_ids'])],
    })


def meaningful(value):
    # A narrow guard against empty/placeholder criteria, not an NLP oracle.
    return bool(value.strip()) and value.strip().casefold().rstrip('.') not in {
        'idem', 'bypass', 'traversal', 'teste', 'test', 'verificar', 'verify',
        'provocar erro', 'chamar sem token', 'n/a', 'todo', 'tbd', 'unknown',
        'triagem', 'nenhum indicador', 'none', '-', '?', 'fixture', 'ok',
    }


def materialize_oracle(library, template_id, check_id, target_id, method, parameters):
    """Render an advisory template into a target-bound, frozen oracle; no execution."""
    if not all(isinstance(x,str) and meaningful(x) for x in (template_id,check_id,target_id,method)) or not isinstance(parameters,dict):
        raise ValueError('invalid template request')
    template = library['templates'].get(template_id)
    if not template or check_id not in template['candidate_check_ids'] or method not in template['methods']:
        raise ValueError('template/check/method incompatible')
    if set(parameters) != set(library['required_parameters']) or not all(
            isinstance(v,str) and meaningful(v) and len(v)<=4096 for v in parameters.values()):
        raise ValueError('template requires concrete parameters')
    if parameters['violation_case'].strip() == parameters['allowed_case'].strip():
        raise ValueError('violation and allowed cases must differ')
    m=library['methods'][method]
    return dict(property=template['property'].format_map(parameters)+ ' Fonte da política: '+parameters['policy_source'],
        method=method, violation_criterion=template['violation_criterion'].format_map(parameters),
        secure_criterion=template['secure_criterion'].format_map(parameters),
        preconditions=[m['precondition'], 'Caso proibido delimitado: '+parameters['violation_case']],
        controls=[m['control'], 'Controle permitido: '+parameters['allowed_case']],
        coverage_scope=target_id+' | '+parameters['scope'], reference_id=check_id,
        template_binding={'template_id':template_id,'parameters':parameters})


def plan_prefix_hash(plan, revision):
    return canonical_hash({**plan, 'revisions':plan['revisions'][:revision+1]})


def validate_plan_approvals(plan, dec, auth, require, incomplete):
    approvals={}; seen=set()
    for d in dec.values():
        if d['kind'] != 'plan': continue
        n=d['plan_revision']
        require(n not in seen, 'conflicting or duplicate plan batch decision'); seen.add(n)
        require(n < len(plan['revisions']), 'plan approval references unknown revision')
        if n >= len(plan['revisions']): continue
        require(d['plan_prefix_sha256']==plan_prefix_hash(plan,n), 'plan approval digest mismatch')
        require(time(d['decided_at'])>=time(plan['revisions'][n]['recorded_at']), 'plan approval predates revision')
        if auth in dec: require(time(d['decided_at'])>=time(dec[auth]['decided_at']), 'plan approval predates audit authorization')
        if d['approved']:
            require(n not in approvals, 'duplicate approved plan revision')
            approvals[n]=d
    incomplete(len(approvals)==len(plan['revisions']), 'plan_batch_approval_pending')
    return approvals


def validate_oracle_definition(oracle, check_id, target_id, canon, library, require):
    if oracle is None:
        return
    binding=oracle.get('template_binding')
    if binding is not None:
        try:
            rendered=materialize_oracle(library,binding['template_id'],check_id,target_id,oracle['method'],binding['parameters'])
            require(oracle==rendered,'template oracle differs from deterministic materialization')
        except (ValueError,KeyError,TypeError):
            require(False,'invalid template binding')
    reference = oracle['reference_id']
    require(reference == check_id or (reference.startswith('DT-') and reference in canon),
            'oracle reference must identify own check or catalog DT candidate')
    for field in ('property', 'violation_criterion', 'secure_criterion', 'coverage_scope'):
        require(meaningful(oracle[field]), 'oracle definition contains placeholder criterion')
    require(all(meaningful(value) for value in oracle['preconditions'] + oracle['controls']),
            'oracle definition contains placeholder control/precondition')
    require(oracle['violation_criterion'].strip() != oracle['secure_criterion'].strip(),
            'oracle violation and secure criteria must differ')


def validate_oracle_result(test, unit, evidence, require):
    oracle = unit['oracle'] if unit else None
    result = test['oracle_result']
    digest = test['oracle_sha256']
    if result is not None or digest is not None or test['status'] in DONE:
        require(oracle is not None, 'conclusive test or oracle result lacks frozen oracle')
        require(result is not None and digest is not None,
                'oracle result and digest must be supplied together')
        if oracle is None or result is None:
            return
        require(digest == canonical_hash(oracle), 'oracle digest differs from frozen plan')
        require(test['method'] == oracle['method'], 'oracle method differs from frozen plan')
        require(test['expected'] == oracle['secure_criterion'], 'test expected differs from frozen secure criterion')
        require(test['started'], 'oracle result for test not started')
        require(set(result['evidence_ids']) <= set(test['evidence_ids']), 'oracle evidence outside test')
        require(all(i in evidence for i in result['evidence_ids']), 'oracle evidence dangling')
        if test['status'] in DONE:
            require(result['preconditions_met'] and result['controls_passed'],
                    'conclusive oracle requires satisfied preconditions and controls')
            require(any(evidence.get(i, {}).get('kind') in LOCAL for i in result['evidence_ids']),
                    'conclusive oracle lacks local evidence')
            require(meaningful(test['observed'] or ''), 'conclusive oracle observation is placeholder')
            expected = 'violation_observed' if test['status'] == 'confirmed' else 'secure_behavior_observed'
            require(result['outcome'] == expected, 'oracle outcome contradicts test status')
            if test['status'] in NEG:
                require(result['scope_complete'], 'negative oracle requires complete planned scope')
        else:
            require(result['outcome'] == 'inconclusive', 'nonconclusive test cannot claim oracle conclusion')


def validate_authorizations(r, decisions, snapshot, evidence, gaps, targets, props, index, require, incomplete, refs, has_local):
    # External authorization records: host/human controlled, not evidence of authenticity by themselves.
    dec={}
    if decisions is not None:
        require(decisions['audit_id']==r['audit_id'] and decisions['snapshot_sha256']==snapshot,'decision file audit/snapshot mismatch')
        dec=index(decisions['decisions'],lambda x:x['id'],'decision')
    def approved(id,kind):
        d=dec.get(id)
        require(d is not None and d['kind']==kind and d['approved'],f'{kind}: no matching approved external decision')
        return d if d is not None and d['kind']==kind and d['approved'] else None
    scope_hash=canonical_hash({k:v for k,v in r['scope'].items() if k!='authorization_id'})
    for d in dec.values(): require(d['scope_sha256']==scope_hash,'external decision scope digest mismatch')
    auth=r['scope']['authorization_id']
    if auth is not None: approved(auth,'audit')
    incomplete(auth is not None,'initial_authorization_missing')
    gate=r['data_gate']; refs(gate['evidence_ids'],evidence,'data gate evidence'); refs(gate['gap_ids'],gaps,'data gate gaps')
    if gate['status']=='verified':
        require(gate['mode']!='blocked' and has_local(gate['evidence_ids']),'verified data gate requires mode and evidence')
        if gate['mode']=='remote': approved(gate['authorization_id'],'transmission')
    else: require(bool(gate['gap_ids']),'unverified data gate requires gap')
    incomplete(gate['status']=='verified','data_gate_not_verified')
    if r['web_research']['enabled']: require(r['web_research']['authorized'],'web research enabled without authorization')
    if r['web_research']['enabled'] and r['web_research']['authorized']: require(auth is not None and 'research' in r['scope']['operations_allowed'],'web research requires initial authorization and explicit scope operation')
    rounds=collections.Counter(x['round'] for x in props.values());require(all(n<=10 for n in rounds.values()),'more than ten proposals in a round')
    for p in props.values():
        refs(p['target_ids'],targets,'proposal targets')
        if p['decision_id'] in dec:
            d=dec[p['decision_id']]
            h=canonical_hash({k:v for k,v in p.items() if k not in ('status','decision_id')})
            require(d['proposal_hashes'].get(p['id'])==h,'proposal differs from external decision content')
        if p['status']=='approved':
            d=approved(p['decision_id'],'expansion')
            require(p['risk']!='external_required','external proposal cannot be approved within local skill')
            if d: require(p['round']==d['round'] and p['id'] in d['proposal_ids'] and set(p['target_ids'])<=set(d['target_ids']),'proposal not covered by external decision')
        elif p['decision_id'] is not None:
            d=dec.get(p['decision_id']);require(d is not None and d['kind']=='expansion' and d['round']==p['round'] and p['id'] in d['proposal_ids'],'proposal decision mismatch')
            if d and p['status']=='rejected': require(not d['approved'],'rejected proposal has approved decision')
    stop=r['stop_criteria']
    if stop['decided_by']=='human':
        d=approved(stop['decision_id'],'stop')
        if d: require(stop['mode']==d['mode'] and set(stop['selected_props'])==set(d['proposal_ids']) and time(stop['decided_at'])==time(d['decided_at']),'stop criteria differs from external decision')
        refs(stop['selected_props'],props,'stop proposal selection')
        require(all(props.get(i,{}).get('status')=='approved' for i in stop['selected_props']),'stop selection contains unapproved proposal')
        require(all(p['status']!='proposed' for p in props.values()),'final decision leaves proposals unresolved; mark deferred/rejected')
    incomplete(stop['decided_by']=='human','human_stop_pending')
    return dec, approved, auth


def validate_check_plan(plan, canon, components, targets, props, dec, r, index, require, incomplete, gaps, library):
    # Frozen plan, monotone addition, canonical units.
    units={}; query_plan=set(); last=None
    for n,rev in enumerate(plan['revisions']):
        require(rev['revision']==n,'plan revisions not consecutive')
        stamp=time(rev['recorded_at']); require(last is None or stamp>=last,'plan revisions not chronological');last=stamp
        require(bool(rev['added_units'] or rev['added_cve_queries']),'empty plan revision')
        for q in rev['added_cve_queries']:
            k=(q['component_id'],q['source_url']);require(k not in query_plan,'duplicate planned CVE query');query_plan.add(k);require(q['component_id'] in components,'planned CVE query references missing component')
        for u in rev['added_units']:
            k=(u['check_id'],u['target_id']);require(k not in units,'duplicate plan unit')
            require(u['target_id'] in targets,'plan target missing')
            if u['check_id'] not in canon:
                p=props.get(u['check_id']);require(p is not None and p['status']=='approved' and u['target_id'] in p['target_ids'],'unknown/alias/unapproved planned check')
                if p and p['decision_id'] in dec: require(stamp>=time(dec[p['decision_id']]['decided_at']),'expansion planned before approval')
            validate_oracle_definition(u['oracle'], u['check_id'], u['target_id'], canon, library, require)
            if u.get('scope_excluded',False):
                require(r['scope']['assessment_mode']=='static_only' and u['applicability']=='applicable'
                        and u['oracle'] is not None and u['oracle']['method']=='dynamic' and meaningful(u['rationale']),
                        'scope exclusion requires applicable dynamic oracle in authorized static-only mode')
            units[k]=(u,stamp,n)
    require(canon<=set(c for c,t in units),'plan omits catalog checks (including inactive profiles)')
    for p in props.values():
        if p['status']=='approved': require(all((p['id'],t) in units for t in p['target_ids']),'approved proposal missing planned target')
    cov=index(r['coverage'],lambda x:(x['check_id'],x['target_id']),'coverage unit')
    require(set(cov)==set(units),'coverage does not reconcile with external plan')
    incomplete(plan['inventory_complete'],'inventory_incomplete')
    if not plan['inventory_complete']: require(bool(gaps),'incomplete inventory requires gap')
    return units, query_plan, cov


def validate_evidence(evidence, snapshot, targets, architecture, controls, gaps, canon, props, components, phase, refs, require, has_local, approved):
    # Evidence and references
    for e in evidence.values():
        require(e['snapshot_sha256']==snapshot,'evidence snapshot mismatch')
        if e['kind'] in LOCAL: require(e['file_path'] is not None or e['artifact_path'] is not None,'local evidence lacks locator')
        require(e['line_start'] is None or e['line_end'] is None or e['line_start']<=e['line_end'],'evidence line range reversed')
        require((e['artifact_path'] is None)==(e['artifact_sha256'] is None),'evidence artifact path/hash mismatch')
    for t in targets.values(): refs(t['evidence_ids'],evidence,'target evidence')
    for a in architecture.values(): refs(a['related_ids'],architecture,'architecture related_ids');refs(a['evidence_ids'],evidence,'architecture evidence')
    for c in controls.values():
        refs(c['evidence_ids'],evidence,'control evidence')
        if c['status']=='verified': require(bool(c['evidence_ids']) and has_local(c['evidence_ids']),'verified control lacks local evidence')
    for g in gaps.values():
        if g['target_id'] is not None: refs([g['target_id']],targets,'gap target')
        if g['check_id'] is not None: require(g['check_id'] in canon or g['check_id'] in props,'gap check unknown')
        if g['component_id'] is not None: refs([g['component_id']],components,'gap component')
        if g['accepted_by_human']:
            d=approved(g['acceptance_decision_id'],'stop')
            if d: require(g['id'] in d['accepted_gap_ids'],'gap acceptance missing from external decision')
        else: require(g['acceptance_decision_id'] is None,'unaccepted gap has acceptance decision')
    for ph in phase.values():
        refs(ph['gap_ids'],gaps,'phase gap');require(all(gaps.get(i,{}).get('phase')==ph['phase'] for i in ph['gap_ids']),'phase gap belongs to other phase')
        if ph['status'] in ('incomplete','blocked','not_run'): require(bool(ph['gap_ids']),'unfinished phase lacks gap')
    for g in gaps.values(): require(g['id'] in phase.get(g['phase'],{}).get('gap_ids',[]),'gap not linked from phase')


def validate_tests(r, snapshot, evidence, phase, tests, controls, units, cov, auth, dec, gaps, approved, refs, require, has_local, approvals):
    trust = r['trust_model']
    review = None
    refs(trust['trust_review_evidence_ids'], evidence, 'trust review evidence')
    if trust['initial_repo_trust'] != trust['repo_trust']:
        require(trust['initial_repo_trust'] == 'hostile' and trust['repo_trust'] == 'semi_trusted',
                'only hostile to semi_trusted reclassification allowed in a completed cycle')
        review = approved(trust['trust_review_decision_id'], 'trust_review')
        require(has_local(trust['trust_review_evidence_ids']), 'trust review lacks local evidence')
        if review and all(i in evidence for i in trust['trust_review_evidence_ids']):
            require(review['mode'] == 'semi_trusted' and review['trust_review_sha256'] == trust_review_hash(trust, snapshot, evidence),
                    'trust review differs from external decision content')
            require(all(time(evidence[i]['observed_at']) <= time(review['decided_at'])
                        for i in trust['trust_review_evidence_ids']), 'trust review predates its evidence')
            if auth in dec:
                require(time(review['decided_at']) >= time(dec[auth]['decided_at']), 'trust review predates audit authorization')
    else:
        require(trust['trust_review_decision_id'] is None and not trust['trust_review_evidence_ids'],
                'unchanged trust cannot claim reclassification')
    dyn=r['dynamic_phase'];started_dynamic=[t for t in tests.values() if t['method']=='dynamic' and t['started']]
    if r['scope']['assessment_mode']=='static_only':
        require('dynamic' not in r['scope']['operations_allowed'] and not started_dynamic, 'static-only scope cannot authorize or start dynamic execution')
    if review:
        require(all(t['started_at'] is not None and time(t['started_at']) >= time(review['decided_at'])
                    for t in started_dynamic), 'dynamic test predates trust review')
    if trust['repo_trust'] == 'hostile':
        require(dyn == 'BLOCKED', 'hostile repository requires blocked dynamic phase')
    if dyn in ('BLOCKED', 'NOT_RUN'):
        require(not started_dynamic, 'blocked/not_run dynamic phase has started tests')
    if started_dynamic or dyn in ('ENABLED','COMPLETED','PARTIAL'):
        require(r['trust_model']['repo_trust']=='semi_trusted','hostile repository cannot execute dynamic tests')
        require(all(controls.get(i,{}).get('status')=='verified' for i in MIN_CONTROLS),'dynamic execution lacks minimum verified controls')
    if dyn=='BLOCKED': require(phase.get(6,{}).get('status')=='blocked','blocked dynamic phase must match phase 6')
    if dyn=='NOT_APPLICABLE': require(phase.get(6,{}).get('status')=='not_applicable' and all(t['status']=='not_applicable' for t in tests.values() if t['method']=='dynamic'),'dynamic not_applicable contradicts planned tests')
    if dyn=='COMPLETED': require(phase.get(6,{}).get('status')=='complete' and bool(started_dynamic),'completed dynamic phase lacks execution')
    if dyn=='PARTIAL': require(phase.get(6,{}).get('status')=='incomplete' and bool(started_dynamic),'partial dynamic phase needs started tests and incomplete phase')
    if dyn=='NOT_RUN': require(phase.get(6,{}).get('status')=='not_run','dynamic not_run phase mismatch')
    require(dyn!='ENABLED','ENABLED is transient; finalize as completed, partial, blocked or not_run')
    if not r['web_research']['enabled']: require(phase.get(7,{}).get('status')=='not_applicable','disabled research phase must be not_applicable')
    else: require(phase.get(7,{}).get('status')!='not_applicable','enabled research cannot be not_applicable')
    for t in tests.values():
        k=(t['check_id'],t['target_id']);require(k in units,'test outside plan');refs(t['evidence_ids'],evidence,'test evidence')
        if t['started']:
            require(auth is not None,'started test lacks initial authorization')
            require(t['method'] in r['scope']['operations_allowed'],'started test method is not in authorized operations')
            require(t['started_at'] is not None and t['finished_at'] is not None,'started test requires timestamps')
            if k in units:
                require(not units[k][0].get('scope_excluded',False),'started test on scope-excluded unit')
                batch=approvals.get(units[k][2])
                require(batch is not None,'started test lacks approved plan batch')
                if batch and t['started_at']: require(time(t['started_at'])>=time(batch['decided_at']),'test predates plan batch approval')
            if t['started_at'] and t['finished_at']:
                require(time(t['started_at'])<=time(t['finished_at']),'test timestamp order')
                if k in units: require(time(t['started_at'])>=units[k][1],'test predates plan unit')
                if auth in dec: require(time(t['started_at'])>=time(dec[auth]['decided_at']),'test predates audit authorization')
            if t['method']=='dynamic':
                require(MIN_CONTROLS<=set(t['controls']),'dynamic test omits control IDs');refs(t['controls'],controls,'test controls')
                require(t['cleanup'] in ('verified','failed','unknown'),'dynamic cleanup missing')
                if t['cleanup']!='verified': require(any(g['phase']==6 and g['check_id']==t['check_id'] and g['target_id']==t['target_id'] for g in gaps.values()),'dynamic cleanup failure lacks gap')
        validate_oracle_result(t, units[k][0] if k in units else None, evidence, require)
        if t['status'] in DONE: require(has_local(t['evidence_ids']),'conclusive test lacks local evidence')
        if k in cov: require(t['id'] in cov[k]['test_ids'],'test missing from its coverage unit')
    return dyn, started_dynamic


def validate_findings_and_coverage(findings, r, tests, evidence, architecture, canon, props, targets, cov, gaps, units, require, refs, has_local, incomplete):
    for f in findings.values():
        refs(f['target_ids'],targets,'finding targets');refs(f['test_ids'],tests,'finding tests');refs(f['evidence'],evidence,'finding evidence')
        refs(f['compensating_controls'],architecture,'finding compensating controls')
        require(all(architecture.get(i,{}).get('kind')=='control' for i in f['compensating_controls']),'compensating control is not architecture control')
        require(all(c in canon or c in props for c in f['check_ids']),'finding has unknown check')
        require(all(tests.get(i,{}).get('check_id') in f['check_ids'] and tests.get(i,{}).get('target_id') in f['target_ids'] for i in f['test_ids']),'finding test outside its check/target')
        refs(f['dynamic_verification']['test_ids'],tests,'finding dynamic tests')
        require(set(f['dynamic_verification']['test_ids'])<=set(f['test_ids']),'dynamic tests not linked to finding')
        require(all(tests.get(i,{}).get('method')=='dynamic' for i in f['dynamic_verification']['test_ids']),'non-dynamic test in dynamic verification')
        if f['dynamic_verification']['status'] in DONE: require(any(tests.get(i,{}).get('status')==f['dynamic_verification']['status'] for i in f['dynamic_verification']['test_ids']),'dynamic verification result unsupported')
        if f['status']=='confirmed':
            require(has_local(f['evidence']) and any(tests.get(i,{}).get('status')=='confirmed' and has_local(set(tests[i]['evidence_ids'])&set(f['evidence'])) for i in f['test_ids'] if i in tests),'confirmed finding lacks linked confirming local evidence')
        if f['reachability']=='not_reachable': require(has_local(f['evidence']),'not_reachable finding lacks local evidence')
        require(f['cwe_id'] not in PROHIBITED_CWE,'prohibited CWE finding mapping')
        if f['asvs_requirement'] is not None: require(f['asvs_requirement'] in f['asvs_requirements'],'ASVS singular ID absent from list')
        if f['lifecycle'] in ('persistent','fixed','regressed','not_retested'): require(r['comparison'] is not None and f['previous_finding_id'] is not None and f['comparison_rationale'] is not None,'lifecycle comparison missing')
        if f['lifecycle']=='fixed': require(r['comparison'] is not None and r['comparison']['scope_equivalent'] and any(tests.get(i,{}).get('status') in NEG for i in f['test_ids']),'fixed finding lacks equivalent-scope negative retest')
    for row in cov.values():
        k=(row['check_id'],row['target_id']);refs(row['test_ids'],tests,'coverage tests');refs(row['finding_ids'],findings,'coverage findings');refs(row['gap_ids'],gaps,'coverage gaps');refs(row['applicability_evidence_ids'],evidence,'applicability evidence')
        require(row['canonical_check_id'] in (None,row['check_id']),'coverage uses noncanonical ID')
        selected=[tests[i] for i in row['test_ids'] if i in tests]
        require(all((t['check_id'],t['target_id'])==k for t in selected),'coverage references test of another pair')
        require(all(row['check_id'] in findings.get(i,{}).get('check_ids',[]) and row['target_id'] in findings.get(i,{}).get('target_ids',[]) for i in row['finding_ids']),'coverage references unrelated finding')
        require(all(gaps.get(i,{}).get('check_id') in (None,row['check_id']) and gaps.get(i,{}).get('target_id') in (None,row['target_id']) for i in row['gap_ids']),'coverage references unrelated gap')
        if row['status']=='detected': require(any(t['status']=='confirmed' for t in selected) and any(findings.get(i,{}).get('status')=='confirmed' and any(t['id'] in findings[i]['test_ids'] and t['status']=='confirmed' for t in selected) for i in row['finding_ids'] if i in findings),'detected unit lacks linked confirmed test/finding')
        if row['status']=='not_detected': require(any(t['status'] in NEG for t in selected) and not any(t['status']=='confirmed' for t in selected),'negative coverage lacks negative test or contradicts confirmed test')
        if any(t['status'] == 'confirmed' and t['oracle_result'] is not None and not t['oracle_result']['scope_complete'] for t in selected):
            require(row['partial'] or row['status']=='coverage_gap', 'partial positive oracle cannot close coverage')
        if row['status']=='not_applicable':
            require(not row['partial'] and not any(t['started'] for t in selected),'not_applicable unit has partial/started tests')
            if k in units and units[k][0]['applicability']!='not_applicable': require(has_local(row['applicability_evidence_ids']),'changed applicability lacks local evidence')
        if row['status']!='not_applicable' and k in units and units[k][0]['applicability']=='not_applicable': require(has_local(row['applicability_evidence_ids']),'changed applicability lacks local evidence')
        if row['status']=='coverage_gap' or row['partial']: require(bool(row['gap_ids']),'incomplete coverage lacks gap')
        if any(t['status'] in ('blocked','inconclusive','not_run','not_executable') for t in selected): require(row['partial'] or row['status']=='coverage_gap','unfinished test hidden by complete coverage unit')
        if row['taxonomy_verified']: require(not (set(row['cwe_ids'])&PROHIBITED_CWE),'coverage contains prohibited CWE mapping')
    for f in findings.values():
        if f['status']=='needs_manual_verification' and f['provenance']['layer']=='core': incomplete(False,'core_hypothesis_pending')
        if f['status']=='confirmed' and f['lifecycle']!='fixed': require(any(f['id'] in row['finding_ids'] and row['status']=='detected' for row in cov.values()),'confirmed finding absent from detected coverage')
    for rel in r['relationships']:
        refs(rel['finding_ids'],findings,'relationship findings');refs(rel['control_ids'],architecture,'relationship controls');refs(rel['evidence_ids'],evidence,'relationship evidence')
        require(all(architecture.get(i,{}).get('kind')=='control' for i in rel['control_ids']),'relationship control not a control')
        if rel['status']=='supported': require(has_local(rel['evidence_ids']),'supported relationship lacks local evidence')
    for event in r['security_events']: refs(event['evidence_ids'],evidence,'security event evidence')
    for secret in r['secret_records']:
        refs(secret['evidence_ids'],evidence,'secret evidence')
        if secret['classification']=='confirmed_secret': require(has_local(secret['evidence_ids']),'confirmed secret lacks local evidence')


def validate_supply_chain(r, components, cves, gaps, query_plan, evidence, refs, require, incomplete, has_local):
    # Supply chain: coverage per component, failed lookups with explicit gaps.
    lookups_by_component=collections.defaultdict(list)
    for l in r['cve_lookups']:
        refs([l['component_id']],components,'lookup component');refs(l['record_ids'],cves,'lookup records');refs(l['gap_ids'],gaps,'lookup gaps')
        lookups_by_component[l['component_id']].append(l)
        require(all(cves.get(i,{}).get('component_id')==l['component_id'] for i in l['record_ids']),'lookup record component mismatch')
        if l['status']!='success':
            require(any(gaps.get(i,{}).get('category')=='cve_lookup_failed' and gaps[i]['component_id']==l['component_id'] for i in l['gap_ids'] if i in gaps),'failed lookup lacks component-specific gap')
            incomplete(False,'cve_lookup_failed')
    lookup_keys={(l['component_id'],l['source']['source_url']) for l in r['cve_lookups']}
    require(query_plan==lookup_keys,'CVE lookups do not reconcile with external query plan')
    require(len(lookup_keys)==len(r['cve_lookups']),'duplicate lookup source/component; consolidate final result and preserve history in evidence')
    def specified(value):
        return isinstance(value, str) and bool(value.strip())
    for c, component in components.items():
        # A successful query is not evidence of a resolved component identity.
        # No ecosystem-specific version inference: the audit must supply the
        # concrete version and state; the validator checks recorded consistency.
        resolved = (component['state'] in ('resolved', 'present')
                    and specified(component['name'])
                    and specified(component['version'])
                    and (specified(component['ecosystem']) or specified(component['purl'])))
        component_gaps = [g for g in gaps.values() if g['component_id']==c and g['phase']==4]
        if not resolved:
            require(any(g['category']=='component_unresolved' for g in component_gaps),
                    'unresolved SBOM component lacks phase 4 component_unresolved gap')
            incomplete(False, 'component_unresolved')
        require(bool(lookups_by_component[c]) or bool(component_gaps), 'SBOM component without lookup or phase 4 gap')
    for cv in cves.values():
        refs([cv['component_id']],components,'CVE component');refs(cv['evidence_ids'],evidence,'CVE evidence')
        require(any(cv['id'] in l['record_ids'] for l in lookups_by_component[cv['component_id']]),'CVE record absent from lookup history')
        if cv['reachability']=='not_reachable': require(has_local(cv['evidence_ids']),'CVE not_reachable lacks local evidence')


def derive_metrics(r, cov, tests, cves, started_dynamic, findings, plan, index, require, incomplete, finalize):
    # Derive taxonomy and metrics. Source verification is not reproduced here.
    universe=set(r['taxonomy']['cwe_universe']);require(not (universe&PROHIBITED_CWE),'prohibited CWE in official universe')
    cwe_rows=collections.defaultdict(list)
    for row in cov.values():
        if row['taxonomy_verified']:
            require(set(row['cwe_ids'])<=universe,'verified CWE outside declared universe')
            for c in row['cwe_ids']: cwe_rows[c].append(row)
    actual_cwe=index(r['cwe_results'],lambda x:x['cwe_id'],'CWE result')
    require(set(actual_cwe)==universe,'CWE results differ from universe')
    expected_cwe=[]
    for c in sorted(universe):
        rows=cwe_rows[c]; states={x['status'] for x in rows};partial=not rows or any(x['partial'] or x['status']=='coverage_gap' for x in rows)
        status='detected' if 'detected' in states else 'coverage_gap' if partial else 'not_detected' if 'not_detected' in states else 'not_applicable'
        checked=any(x['status'] in ('detected','not_detected') and not x['partial'] for x in rows)
        expected={'cwe_id':c,'status':status,'partial':partial,'checked':checked,'rationale':actual_cwe.get(c,{}).get('rationale','No mapped coverage units')}
        if c in actual_cwe and not finalize: require(all(actual_cwe[c][k]==expected[k] for k in ('status','partial','checked')),'CWE result does not match coverage')
        if partial: incomplete(False,'cwe_coverage_partial')
        expected_cwe.append(expected)
    for cat in r['taxonomy']['category_results']:
        if cat['status']=='complete':
            require(r['taxonomy']['official_mapping_verified'] and bool(cat['member_cwe_ids']) and cat['source_sha256'] is not None and any(s['artifact_sha256']==cat['source_sha256'] for s in r['taxonomy']['sources']),'complete category lacks versioned source')
            require(all(c in actual_cwe and cwe_rows[c] and not any(x['partial'] or x['status']=='coverage_gap' for x in cwe_rows[c]) for c in cat['member_cwe_ids']),'complete category has uncovered members')
    if not r['taxonomy']['official_mapping_verified']: incomplete(False,'taxonomy_not_verified')
    if r['taxonomy']['official_mapping_verified']: require(bool(r['taxonomy']['sources']) and any(x['artifact_sha256'] is not None for x in r['taxonomy']['sources']),'verified taxonomy lacks versioned source')
    if any(x['status']!='not_applicable' and not x['taxonomy_verified'] for x in cov.values()): incomplete(False,'applicable_taxonomy_unverified')
    applicable=[x for x in cov.values() if x['status']!='not_applicable']; complete=[x for x in applicable if not x['partial'] and x['status'] in ('detected','not_detected')]
    metrics=copy.deepcopy(r['core_metrics']); counts=collections.Counter(x['status'] for x in expected_cwe)
    metrics['cwe_coverage']={**{k:counts[k] for k in ('detected','not_detected','not_applicable','coverage_gap')},'checked':sum(x['checked'] for x in expected_cwe),'partial':sum(x['partial'] for x in expected_cwe)}
    metrics['coverage_units']={'planned_applicable':len(applicable),'completed_applicable':len(complete),'percentage':round(100*len(complete)/len(applicable),6) if applicable and plan['inventory_complete'] else None}
    secrets=r['secret_records']; confirmed=[x for x in secrets if x['classification']=='confirmed_secret']
    metrics.update(secrets_found=len(confirmed),secrets_exposed_to_client=sum(x['exposed_to_client'] is True for x in confirmed),secrets_suspected=sum(x['classification']=='suspected_secret' for x in secrets),secrets_exposure_unknown=sum(x['exposed_to_client'] is None for x in confirmed))
    relevant=[x for x in cves.values() if x['status']!='not_affected'];reach=collections.Counter(x['reachability'] for x in relevant)
    metrics.update(cve_total=len(relevant),cve_reachable=reach['reachable'],cve_not_reachable=reach['not_reachable'],cve_unknown=reach['unknown'],cve_not_affected=len(cves)-len(relevant))
    dynamic=[x for x in tests.values() if x['method']=='dynamic'];states=collections.Counter(x['status'] for x in dynamic)
    metrics['dynamic_tests_executed']=len(started_dynamic)
    for k in ('confirmed','refuted','not_executable','blocked','inconclusive','not_run','not_applicable','not_detected'): metrics['dynamic_'+k]=states[k]
    pc=collections.Counter(x['provenance']['layer'] for x in findings.values());provenance={k:pc[k] for k in ('core','web_research')}
    return metrics, provenance, expected_cwe, applicable, complete


def derive_scope_completion(r,plan,units,cov,gaps,tests,phase,reasons,approvals,require):
    excluded={k for k,(u,_,n) in units.items() if u.get('scope_excluded',False)}
    excluded_gaps=set()
    for k in excluded:
        row=cov.get(k)
        if not row: continue
        require(row['status']=='coverage_gap' and not row['finding_ids'],'scope exclusion must remain uncovered, never not_applicable or negative')
        require(all(not tests.get(i,{}).get('started') for i in row['test_ids']),'excluded scope cannot contain started tests')
        linked={i for i in row['gap_ids'] if i in gaps and gaps[i]['category']=='scope_excluded_dynamic'
                and gaps[i]['phase']==6 and (gaps[i]['check_id'],gaps[i]['target_id'])==k and gaps[i]['component_id'] is None}
        require(bool(linked),'excluded unit requires explicit phase 6 scope gap')
        excluded_gaps.update(linked)
    require(all(g['id'] in excluded_gaps for g in gaps.values() if g['category']=='scope_excluded_dynamic'), 'scope gap not tied to frozen excluded unit')
    if excluded:
        require(r['dynamic_phase'] in ('BLOCKED','NOT_RUN') and phase.get(6,{}).get('status') in ('blocked','not_run'),'excluded dynamic work must remain blocked or not_run')
    included=[row for k,row in cov.items() if k not in excluded and row['status']!='not_applicable']
    finished=[row for row in included if row['status'] in ('detected','not_detected') and not row['partial']]
    rs=set(reasons)
    # Remove ONLY consequences of explicitly excluded dynamic work, never other gaps.
    if excluded and r['scope']['assessment_mode']=='static_only' and all(units[k][2] in approvals for k in excluded):
        if set(gaps)==excluded_gaps: rs.discard('coverage_gaps_present')
        if len(included)==len(finished): rs.discard('coverage_units_incomplete')
        if not any(row['partial'] or row['status']=='coverage_gap' for row in included): rs.discard('cwe_coverage_partial')
        if not any(not row['taxonomy_verified'] for row in included): rs.discard('applicable_taxonomy_unverified')
        if set(phase.get(6,{}).get('gap_ids',[]))==excluded_gaps: rs.discard('dynamic_phase_incomplete')
    if not included: rs.add('no_in_scope_applicable_units')
    return dict(status='INCOMPLETE' if rs else 'COMPLETE',mode=r['scope']['assessment_mode'],
                planned_applicable=len(included),completed_applicable=len(finished),excluded_units=len(excluded),
                percentage=round(100*len(finished)/len(included),6) if included and plan['inventory_complete'] else None,
                reasons=sorted(rs))


def validate(report, plan, plan_hash, decisions=None, prior=None, finalize=False):
    r=copy.deepcopy(report)
    errors=[]; reasons=[]
    def require(ok, message):
        if not ok: errors.append(message)
    def incomplete(ok, message):
        if not ok: reasons.append(message)
    # Validate draft before dereferencing. Draft may use placeholder metrics/flags.
    for doc,name in [(r,'audit-report.schema.json'),(plan,'check-plan.schema.json')]+([(decisions,'human-decisions.schema.json')] if decisions is not None else [])+([(prior,'check-plan.schema.json')] if prior is not None else []):
        errors.extend(schema_errors(doc,name))
    if errors: return r,errors
    catalog, catalog_hash=load(ROOT/'catalog-index.json')
    _, skill_hash=load_bytes(ROOT/'SKILL.md')
    known={i['id']:i['canonical_id'] for i in catalog['checks']}
    canon=set(known.values())
    require(catalog['skill_version']==VERSION,'catalog version mismatch')
    errors.extend(verify_catalog(catalog))
    require(r['skill_sha256']==skill_hash,'skill_sha256 does not match installed skill')
    snap=r['snapshot']; snapshot=snap['manifest_sha256']
    require(plan['audit_id']==r['audit_id'] and plan['snapshot_sha256']==snapshot,'plan audit/snapshot mismatch')
    require(plan['catalog_sha256']==catalog_hash,'plan catalog mismatch')
    require(r['check_manifest']=={'plan_sha256':plan_hash,'catalog_sha256':catalog_hash,'revision':len(plan['revisions'])-1},'report check_manifest does not match external plan')
    if prior is not None:
        require(all(prior[k]==plan[k] for k in ('audit_id','snapshot_sha256','catalog_sha256')),'prior plan identity mismatch')
        require(plan['revisions'][:len(prior['revisions'])]==prior['revisions'],'prior plan revisions changed or removed')
    def index(rows, key, label):
        d={}
        for row in rows:
            k=key(row)
            require(k not in d,f'duplicate {label}: record index {len(d)}')
            d[k]=row
        return d
    def refs(values, table, label):
        require(all(v in table for v in values),f'{label}: dangling reference')
    def has_local(ids):
        return any(evidence.get(i,{}).get('kind') in LOCAL for i in ids)
    targets=index(r['targets'],lambda x:x['id'],'target')
    evidence=index(r['evidence'],lambda x:x['id'],'evidence')
    tests=index(r['tests'],lambda x:x['id'],'test')
    findings=index(r['findings'],lambda x:x['id'],'finding')
    index(r['findings'],lambda x:x['fingerprint'],'finding fingerprint')
    gaps=index(r['coverage_gaps'],lambda x:x['id'],'gap')
    controls=index(r['trust_model']['controls'],lambda x:x['id'],'sandbox control')
    architecture=index(r['architecture'],lambda x:x['id'],'architecture')
    components=index(r['sbom']['components'],lambda x:x['id'],'SBOM component')
    cves=index(r['cve_records'],lambda x:x['id'],'CVE record')
    index(r['secret_records'],lambda x:x['id'],'secret record')
    index(r['relationships'],lambda x:x['id'],'relationship')
    index(r['security_events'],lambda x:x['id'],'security event')
    props=index(r['expansion_proposals'],lambda x:x['id'],'proposal')
    phase=index(r['phase_results'],lambda x:x['phase'],'phase')
    require(set(phase)==set(range(9)),'phase_results must cover phases 0..8 exactly once')
    dec, approved, auth = validate_authorizations(r, decisions, snapshot, evidence, gaps, targets, props, index, require, incomplete, refs, has_local)
    library,_=load(ROOT/'oracle-library.json')
    approvals=validate_plan_approvals(plan,dec,auth,require,incomplete)
    units, query_plan, cov = validate_check_plan(plan, canon, components, targets, props, dec, r, index, require, incomplete, gaps, library)
    validate_evidence(evidence, snapshot, targets, architecture, controls, gaps, canon, props, components, phase, refs, require, has_local, approved)
    dyn, started_dynamic = validate_tests(r, snapshot, evidence, phase, tests, controls, units, cov, auth, dec, gaps, approved, refs, require, has_local, approvals)
    validate_findings_and_coverage(findings, r, tests, evidence, architecture, canon, props, targets, cov, gaps, units, require, refs, has_local, incomplete)
    validate_supply_chain(r, components, cves, gaps, query_plan, evidence, refs, require, incomplete, has_local)
    metrics, provenance, expected_cwe, applicable, complete = derive_metrics(r, cov, tests, cves, started_dynamic, findings, plan, index, require, incomplete, finalize)
    changed=None if snap['final_manifest_sha256'] is None else snapshot!=snap['final_manifest_sha256']
    incomplete(changed is False,'snapshot_changed_or_unverified')
    incomplete(not gaps,'coverage_gaps_present')
    incomplete(len(complete)==len(applicable),'coverage_units_incomplete')
    incomplete(all(phase.get(i,{}).get('status')=='complete' for i in (0,1,2,3,4,5,8)),'required_phase_incomplete')
    incomplete(dyn in ('COMPLETED','NOT_APPLICABLE'),'dynamic_phase_incomplete')
    incomplete(phase.get(7,{}).get('status')==('complete' if r['web_research']['enabled'] else 'not_applicable'),'research_phase_incomplete')
    # Require authorization and a completed plan, not absence of findings.
    incomplete(bool(units) and bool(targets),'plan_empty')
    incomplete(bool(applicable),'no_applicable_units')
    expected_status='INCOMPLETE' if reasons else 'COMPLETE'
    scoped=derive_scope_completion(r,plan,units,cov,gaps,tests,phase,reasons,approvals,require)

    if finalize and not errors:
        r['core_metrics']=metrics;r['provenance']=provenance;r['cwe_results']=expected_cwe;r['snapshot']['changed']=changed
        r['audit_status']=expected_status;r['audit_status_reasons']=sorted(set(reasons));r['scope_completion']=scoped
        r['validation']={'schema_status':'passed','semantic_status':'passed','validator':'validate-audit.py '+VERSION,'limitations':['Consistency only; trusted custody, actual execution, evidence truth, taxonomy membership and isolation require external verification. Call graph counts remain source-reported.']}
        errors.extend(schema_errors(r,'audit-report.schema.json'))
    elif not finalize:
        require(r['core_metrics']==metrics,'derived core_metrics mismatch (call graph counts excluded from derivation)');require(r['provenance']==provenance,'provenance counts mismatch');require(snap['changed']==changed,'snapshot changed flag mismatch')
        require(r['scope_completion']==scoped,'scope_completion differs from derived scope')
        require(r['audit_status']==expected_status,'audit_status inconsistent with plan, phases, gaps, snapshot or decisions')
        require(set(r['audit_status_reasons'])==set(reasons),'audit_status_reasons mismatch')
        require(r['validation']['schema_status']=='passed' and r['validation']['semantic_status']=='passed' and r['validation']['validator']=='validate-audit.py '+VERSION,'report not finalized by current validator')
    return r,errors

def load_bytes(path):
    with pathlib.Path(path).open('rb') as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError('input exceeds limit')
    return raw, sha(raw)

def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('report', nargs='?', type=pathlib.Path)
    a.add_argument('--plan', type=pathlib.Path)
    a.add_argument('--decisions', type=pathlib.Path)
    a.add_argument('--prior-plan', type=pathlib.Path)
    a.add_argument('--finalize', type=pathlib.Path, help='create new output; never overwrite')
    modes = a.add_mutually_exclusive_group()
    modes.add_argument('--verify-package', action='store_true', help='verify reference bytes and print installed hashes')
    modes.add_argument('--catalog-list', metavar='SECTION', help='list compact check IDs for all or a section such as 3.1')
    modes.add_argument('--oracle-template', metavar='FAMILY', help='show a single oracle family or list all families')
    modes.add_argument('--materialize-oracles', type=pathlib.Path, help='render array of template requests; no approval or execution')
    modes.add_argument('--plan-digest', type=pathlib.Path, help='print canonical revision-prefix hashes for human batch approval')
    args = a.parse_args()
    if args.verify_package or args.catalog_list or args.oracle_template or args.materialize_oracles or args.plan_digest:
        if any((args.report, args.plan, args.decisions, args.prior_plan, args.finalize)):
            a.error('package modes cannot be combined with report arguments')
    elif args.report is None or args.plan is None:
        a.error('report and --plan are required for report validation')
    try:
        if args.verify_package or args.catalog_list or args.oracle_template or args.materialize_oracles or args.plan_digest:
            catalog, digest = load(ROOT/'catalog-index.json')
            errors = verify_catalog(catalog)
            if catalog['skill_version'] != VERSION:
                errors.append('catalog version mismatch')
            if errors:
                for error in errors:
                    print('INVALID:', error, file=sys.stderr)
                return 1
            if args.oracle_template:
                library,_=load(ROOT/'oracle-library.json')
                if args.oracle_template=='all':
                    print(json.dumps({k:dict(title=t['title'],methods=t['methods']) for k,t in library['templates'].items()},ensure_ascii=False,indent=2))
                else:
                    if args.oracle_template not in library['templates']: raise ValueError('unknown template')
                    print(json.dumps(dict(template_id=args.oracle_template,template=library['templates'][args.oracle_template],required_parameters=library['required_parameters'],methods=library['methods']),ensure_ascii=False,indent=2))
            elif args.materialize_oracles:
                library,_=load(ROOT/'oracle-library.json')
                requests,_=load(args.materialize_oracles)
                if not isinstance(requests,list) or len(requests)>10000: raise ValueError('invalid template batch')
                result=[]; pairs=set()
                for req in requests:
                    if not isinstance(req,dict) or set(req)!={'template_id','check_id','target_id','method','parameters'}: raise ValueError('invalid template request')
                    pair=(req['check_id'],req['target_id'])
                    if pair in pairs or not all(isinstance(x,str) and meaningful(x) for x in pair): raise ValueError('invalid/duplicate pair')
                    if not any(x['id']==pair[0] and x['canonical_id']==pair[0] for x in catalog['checks']): raise ValueError('noncanonical template check')
                    pairs.add(pair)
                    oracle=materialize_oracle(library,**req)
                    result.append(dict(check_id=pair[0],target_id=pair[1],oracle=oracle,oracle_sha256=canonical_hash(oracle)))
                print(json.dumps(result,ensure_ascii=False,indent=2,allow_nan=False))
            elif args.plan_digest:
                plan,_=load(args.plan_digest)
                if schema_errors(plan,'check-plan.schema.json'): raise ValueError('invalid plan schema')
                if plan['catalog_sha256']!=digest: raise ValueError('plan catalog mismatch')
                print(json.dumps([dict(plan_revision=n,plan_prefix_sha256=plan_prefix_hash(plan,n)) for n in range(len(plan['revisions']))],indent=2))
            elif args.verify_package:
                print('skill_version:', VERSION)
                print('skill_sha256:', load_bytes(ROOT/'SKILL.md')[1])
                print('catalog_sha256:', digest)
                print('Reference bytes consistent with installed index; compare hashes with trusted custody.')
            else:
                rows = [x for x in catalog['checks'] if args.catalog_list == 'all' or x['section'] == args.catalog_list]
                if not rows:
                    a.error('unknown catalog section')
                print('id\tcanonical_id\tsection\ttemplate_candidates')
                for x in rows:
                    print(x['id'], x['canonical_id'], x['section'], ','.join(x['oracle_template_candidates']), sep='\t')
            return 0
        report,_=load(args.report);plan,h=load(args.plan);dec=load(args.decisions)[0] if args.decisions else None;prior=load(args.prior_plan)[0] if args.prior_plan else None
        result,errors=validate(report,plan,h,dec,prior,finalize=bool(args.finalize))
        if not errors and args.finalize:
            # Recheck independently using the final states; output only if both pass.
            _,errors=validate(result,plan,h,dec,prior,finalize=False)
        if errors:
            for e in errors[:100]: print('INVALID:',e,file=sys.stderr)
            print(f'Validation failed: {len(errors)} errors.',file=sys.stderr);return 1
        if args.finalize:
            with args.finalize.open('x',encoding='utf-8') as f: json.dump(result,f,ensure_ascii=False,indent=2,allow_nan=False);f.write('\n')
        print(f'VALID {result["audit_status"]}: report consistency only; not a release authorization.')
        return 0
    except (OSError,ValueError,TypeError,KeyError,RecursionError) as exc:
        print('INPUT/RUNTIME ERROR:',type(exc).__name__,file=sys.stderr);return 2

if __name__=='__main__': sys.exit(main())
