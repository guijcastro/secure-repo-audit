#!/usr/bin/env python3
"""Synthetic contract regression only. Does not audit any repository."""
import copy
import importlib.util
import json
import pathlib
import tempfile
import unittest
import subprocess
import sys
from unittest import mock
ROOT=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('validate_audit',ROOT/'validate-audit.py');v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
A='11111111-1111-4111-8111-111111111111'; SNAP='a'*64; TIME='2026-11-30T10:00:00-03:00'; LATER='2026-11-30T10:10:00-03:00'; CHECK='BASE-A01-CWE-22'

def fixture_oracle(check=CHECK, method='static'):
    return dict(property='Private fixture path remains inside authorized root',
                method=method, violation_criterion='Private canary outside logical root is accessed',
                secure_criterion='Fixture access remains within authorized root',
                preconditions=['Synthetic source path and private canary are present'],
                controls=['Authorized in-root path resolves correctly'],
                coverage_scope='All paths of the single synthetic fixture handler', reference_id=check)

def fixture_result(outcome='secure_behavior_observed', complete=True):
    return dict(outcome=outcome,preconditions_met=True,controls_passed=True,scope_complete=complete,evidence_ids=['E1'])

def approve_batches(plan,decisions):
    # Synthetic trusted host ONLY; never use to create real approvals.
    decisions['decisions']=[d for d in decisions['decisions'] if d['kind']!='plan']
    base=next(d for d in decisions['decisions'] if d['kind']=='audit')
    for i,rev in enumerate(plan['revisions']):
        decisions['decisions'].append(dict(base,id=f'PLAN-{i}',kind='plan',mode='batch',
            decided_at=rev['recorded_at'],plan_revision=i,plan_prefix_sha256=v.plan_prefix_hash(plan,i)))


def build():
    catalog,ch=v.load(ROOT/'catalog-index.json');_,sh=v.load_bytes(ROOT/'SKILL.md')
    canonical=sorted({x['canonical_id'] for x in catalog['checks']})
    units=[dict(check_id=c,target_id='T1',applicability='applicable' if c==CHECK else 'not_applicable',rationale='Synthetic contract fixture only',oracle=fixture_oracle() if c==CHECK else None) for c in canonical]
    plan=dict(audit_id=A,snapshot_sha256=SNAP,catalog_sha256=ch,inventory_complete=True,revisions=[dict(revision=0,recorded_at=TIME,reason='Synthetic initial plan',added_units=units,added_cve_queries=[])])
    evidence=dict(id='E1',snapshot_sha256=SNAP,kind='local_static',file_path='synthetic.txt',line_start=1,line_end=1,artifact_path=None,artifact_sha256=None,observed_at=LATER,description='Fabricated regression data; not a real audit',redacted=True,source=None)
    scope=dict(assessment_mode='full',roots=['synthetic'],exclusions=[],environment='synthetic',profile='baseline',profiles_active=[],operations_allowed=['static'],network_policy='deny',data_policy='local only',budget='bounded synthetic',authorization='Synthetic fixture authorization',objective='Contract regression',authorization_id='D1')
    decision_base=dict(scope_sha256=v.canonical_hash({k:x for k,x in scope.items() if k!='authorization_id'}),round=None,approved=True,proposal_ids=[],target_ids=[],scope_description='Synthetic contract only',event_ref='fixture event',proposal_hashes={},accepted_gap_ids=[],trust_review_sha256=None)
    decisions=dict(audit_id=A,snapshot_sha256=SNAP,decisions=[dict(decision_base,id='D1',kind='audit',decided_at=TIME,mode='audit'),dict(decision_base,id='D2',kind='stop',decided_at=LATER,mode='stop')])
    tests=[dict(id='X1',check_id=CHECK,target_id='T1',method='static',tool_name=None,rule_id=None,hypothesis='Synthetic check',preconditions=[],expected=fixture_oracle()['secure_criterion'],observed='Synthetic fixture access remained within the root',status='not_detected',started=True,started_at=TIME,finished_at=LATER,evidence_ids=['E1'],limitations=[],fixture=None,budget=None,cleanup='not_applicable',controls=[],oracle_sha256=v.canonical_hash(fixture_oracle()),oracle_result=fixture_result())]
    cov=[dict(check_id=u['check_id'],target_id='T1',status='not_detected' if u['check_id']==CHECK else 'not_applicable',partial=False,cwe_ids=['CWE-22'] if u['check_id']==CHECK else [],asvs_requirements=[],taxonomy_verified=True,test_ids=['X1'] if u['check_id']==CHECK else [],finding_ids=[],gap_ids=[],rationale='Fixture scope',canonical_check_id=None,applicability_evidence_ids=[]) for u in units]
    source=dict(source_url='https://example.invalid/synthetic',source_type='official',retrieved_at=TIME,version='fixture',published_at=None,staleness_risk=False,artifact_sha256='b'*64)
    metrics=dict(cwe_coverage={k:0 for k in ('checked','detected','not_detected','not_applicable','coverage_gap','partial')},coverage_units=dict(planned_applicable=0,completed_applicable=0,percentage=None),call_graph_fidelity=dict(resolved=0,dynamic_unresolved=0))
    for k in ('secrets_found','secrets_exposed_to_client','secrets_suspected','secrets_exposure_unknown','cve_total','cve_reachable','cve_not_reachable','cve_unknown','cve_not_affected','dynamic_tests_executed','dynamic_confirmed','dynamic_refuted','dynamic_not_executable','dynamic_blocked','dynamic_inconclusive','dynamic_not_run','dynamic_not_applicable','dynamic_not_detected'): metrics[k]=0
    r=dict(audit_id=A,repo_commit=None,audited_at=LATER,skill_version=v.VERSION,skill_sha256=sh,scope=scope,snapshot=dict(manifest_sha256=SNAP,final_manifest_sha256=SNAP,manifest_path='synthetic.json',changed=None,lockfiles=[],history_scope='synthetic'),trust_model=dict(initial_repo_trust='semi_trusted',trust_review_decision_id=None,trust_review_evidence_ids=[],repo_trust='semi_trusted',sandbox_boundary='none required for fixture',rationale='fixture',controls=[]),dynamic_phase='NOT_APPLICABLE',tools_used={k:[] for k in ('sast','secrets','sbom','sandbox','call_graph','cve_sources','other')},model=dict(identity=None,version=None,parameters=None,data_processing='synthetic local'),taxonomy=dict(sources=[source],cwe_universe=['CWE-22'],official_mapping_verified=True,category_results=[]),sbom=dict(format=None,path=None,sha256=None,components=[],limitations=[]),architecture=[],targets=[dict(id='T1',kind='scope',component='fixture',locator='synthetic',origin='observed',evidence_ids=['E1'])],evidence=[evidence],tests=tests,coverage=cov,cwe_results=[dict(cwe_id='CWE-22',status='not_detected',partial=False,checked=True,rationale='Fixture negative')],cve_records=[],cve_lookups=[],secret_records=[],audit_status='INCOMPLETE',audit_status_reasons=['draft'],phase_results=[dict(phase=i,status='not_applicable' if i in (6,7) else 'complete',rationale='synthetic fixture',gap_ids=[]) for i in range(9)],core_metrics=metrics,findings=[],relationships=[],coverage_gaps=[],security_events=[],provenance=dict(core=0,web_research=0),stop_criteria=dict(mode='stop',selected_props=[],rationale='fixture',decided_by='human',decided_at=LATER,decision_id='D2'),web_research=dict(enabled=False,authorized=False),web_research_appendix=[],comparison=None,validation=dict(schema_status='unavailable',semantic_status='unavailable',validator=None,limitations=['draft']),retention=dict(artifact_root='synthetic',access_policy='fixture',retention_policy='fixture'),check_manifest=dict(plan_sha256=v.canonical_hash(plan),catalog_sha256=ch,revision=0),expansion_proposals=[],data_gate=dict(mode='local',status='verified',rationale='synthetic gate',evidence_ids=['E1'],authorization_id=None,gap_ids=[]))
    r['scope_completion']=dict(status='INCOMPLETE',mode='full',planned_applicable=0,completed_applicable=0,excluded_units=0,percentage=None,reasons=['draft'])
    approve_batches(plan,decisions)
    return r,plan,decisions

class Contract(unittest.TestCase):
    def setUp(self): self.r,self.p,self.d=build()
    def validate(self,finalize=True,decisions=True,prior=None,reapprove=True):
        # Use actual serialized plan hash; tests that modify a trusted plan explicitly rebind draft.
        if reapprove: approve_batches(self.p,self.d)
        h=v.canonical_hash(self.p);self.r['check_manifest']['plan_sha256']=h;self.r['check_manifest']['revision']=len(self.p['revisions'])-1
        return v.validate(self.r,self.p,h,self.d if decisions else None,prior,finalize)
    def invalid(self,needle=None):
        _,e=self.validate(); self.assertTrue(e)
        if needle:self.assertTrue(any(needle in x for x in e),e)
    def gap(self,phase=6,category='sandbox',check_id=None,target_id=None,component_id=None):
        g=dict(id='G1',phase=phase,category=category,check_id=check_id,target_id=target_id,component_id=component_id,reason='fixture gap',impact='fixture incomplete',resolution=None,accepted_by_human=False,acceptance_decision_id=None);self.r['coverage_gaps'].append(g);self.r['phase_results'][phase]['gap_ids'].append('G1');return g
    def test_01_complete_and_check(self):
        final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['audit_status'],'COMPLETE');self.assertEqual(final['core_metrics']['coverage_units']['percentage'],100);self.r=final;_,e=self.validate(False);self.assertFalse(e,e)
    def test_02_incomplete_valid(self):
        self.r['dynamic_phase']='BLOCKED';self.r['phase_results'][6]['status']='blocked';self.gap();final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['audit_status'],'INCOMPLETE');self.r=final;_,e=self.validate(False);self.assertFalse(e,e)
    def test_03_duplicate_phases(self): self.r['phase_results'][1]=copy.deepcopy(self.r['phase_results'][0]);self.invalid('duplicate phase')
    def test_04_missing_check(self): self.r['coverage'].pop();self.invalid('coverage does not reconcile')
    def test_05_plan_omission(self): self.p['revisions'][0]['added_units'].pop();self.invalid('plan omits catalog checks')
    def test_06_false_confirmation(self): self.r['tests'][0].update(status='confirmed',started=False,evidence_ids=[]);self.invalid('violates')
    def test_07_wrong_snapshot_flag(self):
        self.r['snapshot']['final_manifest_sha256']='c'*64;final,e=self.validate();self.assertFalse(e,e);self.assertTrue(final['snapshot']['changed']);self.assertEqual(final['audit_status'],'INCOMPLETE');self.r=final;self.r['snapshot']['changed']=False;_,e=self.validate(False);self.assertTrue(any('snapshot changed flag' in x for x in e),e)
    def test_08_forged_decision(self): _,e=self.validate(decisions=False);self.assertTrue(any('no matching approved external decision' in x for x in e),e)
    def test_09_changed_scope(self): self.r['scope']['roots'].append('new-root');self.invalid('scope digest mismatch')
    def test_10_cve_failure_gap(self):
        self.r['sbom']['components']=[dict(id='C1',name='synthetic',ecosystem='npm',purl=None,version='1.0',scope='runtime',relationship='direct',state='resolved',integrity=None,origin=None)];self.p['revisions'][0]['added_cve_queries']=[dict(component_id='C1',source_url=self.r['taxonomy']['sources'][0]['source_url'])];self.r['cve_lookups']=[dict(component_id='C1',source=self.r['taxonomy']['sources'][0],status='failed',record_ids=[],reason='fixture failure',gap_ids=[])];self.invalid('failed lookup lacks')
        self.gap(4,'cve_lookup_failed',component_id='C1');self.r['cve_lookups'][0]['gap_ids']=['G1'];final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['audit_status'],'INCOMPLETE')
    def test_11_dangling_evidence(self): self.r['tests'][0]['evidence_ids']=['missing'];self.invalid('dangling reference')
    def test_12_remote_no_approval(self): self.r['data_gate']['mode']='remote';self.invalid('transmission: no matching')
    def test_13_dynamic_without_controls(self): self.r['dynamic_phase']='COMPLETED';self.r['phase_results'][6]['status']='complete';self.r['tests'][0].update(method='dynamic',fixture='fixture',budget='bounded',controls=['preflight'],cleanup='verified');self.invalid('minimum verified controls')
    def test_14_omitted_negative_execution(self): self.r['tests'][0].update(status='not_run',started=False,started_at=None,finished_at=None,oracle_sha256=None,oracle_result=None);self.invalid('negative coverage lacks')
    def test_15_tampered_metrics(self):
        self.r,e=self.validate();self.assertFalse(e,e);self.r['core_metrics']['coverage_units']['percentage']=0;_,e=self.validate(False);self.assertTrue(any('derived core_metrics' in x for x in e),e)
    def test_16_pending_human(self): self.r['stop_criteria'].update(mode='pending',decided_by='pending_human',decided_at=None,decision_id=None);final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['audit_status'],'INCOMPLETE')
    def test_17_prior_plan_modified(self): prior=copy.deepcopy(self.p);self.p['revisions'][0]['reason']='modified';_,e=self.validate(prior=prior);self.assertTrue(any('prior plan revisions' in x for x in e),e)
    def test_18_alias_in_plan(self): self.p['revisions'][0]['added_units'].append(dict(check_id='VC-37',target_id='T1',applicability='applicable',rationale='alias',oracle=None));self.invalid('unknown/alias/unapproved')
    def test_19_cli_finalize_and_verify(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td);(p/'plan.json').write_text(json.dumps(self.p));self.r['check_manifest']['plan_sha256']=v.load(p/'plan.json')[1];(p/'draft.json').write_text(json.dumps(self.r));(p/'decisions.json').write_text(json.dumps(self.d))
            args=[sys.executable,str(ROOT/'validate-audit.py'),str(p/'draft.json'),'--plan',str(p/'plan.json'),'--decisions',str(p/'decisions.json')];x=subprocess.run(args+['--finalize',str(p/'final.json')],capture_output=True,text=True);self.assertEqual(x.returncode,0,x.stderr);args[2]=str(p/'final.json');x=subprocess.run(args,capture_output=True,text=True);self.assertEqual(x.returncode,0,x.stderr)
    def test_20_hostile_valid_blocked(self): self.r['trust_model'].update(repo_trust='hostile',initial_repo_trust='hostile');self.r['dynamic_phase']='BLOCKED';self.r['phase_results'][6]['status']='blocked';self.gap();final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['audit_status'],'INCOMPLETE')

    def test_21_confirmed_finding(self):
        f=dict(id='F1',fingerprint='d'*64,title='Synthetic finding',provenance=dict(layer='core',source_type='tool',source_url=None,retrieved_at=None),target_ids=['T1'],check_ids=[CHECK],owasp_2025_category=None,risk_categories=[],cwe_id='CWE-22',asvs_requirement=None,asvs_requirements=[],taxonomy_gap=False,taxonomy_rationale='Fixture',severity='medium',intrinsic_severity='medium',potential_severity='medium',severity_rationale='Fixture',cvss=None,status='confirmed',confidence='high',reachability='unknown',reachability_rationale='Fixture',needs_manual_triage=True,exploitability='not_demonstrated',properties=['confidentiality'],impact='Fixture',preconditions=[],compensating_controls=[],vibe_coding_pattern=False,vibe_pattern_ids=[],evidence=['E1'],test_ids=['X1'],dynamic_verification=dict(status='not_applicable',test_ids=[],rationale='Static fixture'),remediation='Fixture',regression_test='Fixture',remediation_priority='P2',priority_rationale='Fixture',false_positive_risk='low',lifecycle='new',previous_finding_id=None,comparison_rationale=None)
        self.r['findings']=[f];self.r['tests'][0].update(status='confirmed',oracle_result=fixture_result('violation_observed'),observed='Synthetic canary access outside root');row=next(x for x in self.r['coverage'] if x['check_id']==CHECK);row.update(status='detected',finding_ids=['F1']);final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['core_metrics']['cwe_coverage']['detected'],1)
        self.r['findings'][0]['evidence']=[];self.invalid('violates')
    def test_22_approved_expansion(self):
        prop=dict(id='PROP-01',round=1,target_ids=['T1'],rationale='Synthetic extra check',instruction='Inspect synthetic marker',oracle='No marker',cost='low',risk='non_destructive',cwe_candidates=[],risk_categories=[],status='approved',source=None,decision_id='D3');self.r['expansion_proposals']=[prop]
        d=dict(self.d['decisions'][0],id='D3',kind='expansion',round=1,mode='selected',proposal_ids=['PROP-01'],target_ids=['T1'],proposal_hashes={'PROP-01':v.canonical_hash({k:x for k,x in prop.items() if k not in ('status','decision_id')})});self.d['decisions'].append(d)
        self.p['revisions'].append(dict(revision=1,recorded_at=TIME,reason='Approved',added_units=[dict(check_id='PROP-01',target_id='T1',applicability='applicable',rationale='Fixture',oracle=fixture_oracle('PROP-01'))],added_cve_queries=[]))
        t=dict(self.r['tests'][0],id='X2',check_id='PROP-01',oracle_sha256=v.canonical_hash(fixture_oracle('PROP-01')));self.r['tests'].append(t);row=dict(next(x for x in self.r['coverage'] if x['check_id']==CHECK),check_id='PROP-01',test_ids=['X2']);self.r['coverage'].append(row);final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['core_metrics']['coverage_units']['planned_applicable'],2)
        prop['instruction']='Tampered instruction';self.invalid('proposal differs')
    def test_23_unreported_cve_lookup(self):
        self.r['sbom']['components']=[dict(id='C1',name='synthetic',ecosystem='npm',purl=None,version='1.0',scope='runtime',relationship='direct',state='resolved',integrity=None,origin=None)]
        self.p['revisions'][0]['added_cve_queries']=[dict(component_id='C1',source_url='https://example.invalid/source')];self.invalid('CVE lookups do not reconcile')
    def test_24_gap_acceptance_forged(self):
        self.r['dynamic_phase']='BLOCKED';self.r['phase_results'][6]['status']='blocked';g=self.gap();g['accepted_by_human']=True;self.invalid('stop: no matching')
    def test_25_unknown_inventory_percentage(self):
        self.p['inventory_complete']=False;self.gap(1,'inventory');final,e=self.validate();self.assertFalse(e,e);self.assertIsNone(final['core_metrics']['coverage_units']['percentage']);self.assertEqual(final['audit_status'],'INCOMPLETE')

    def component_with_lookup(self, **changes):
        component=dict(id='C1',name='synthetic',ecosystem='npm',purl=None,version='1.0',scope='runtime',relationship='direct',state='resolved',integrity=None,origin=None)
        component.update(changes)
        self.r['sbom']['components']=[component]
        source=self.r['taxonomy']['sources'][0]
        self.p['revisions'][0]['added_cve_queries']=[dict(component_id='C1',source_url=source['source_url'])]
        self.r['cve_lookups']=[dict(component_id='C1',source=source,status='success',record_ids=[],reason=None,gap_ids=[])]
    def test_26_successful_empty_lookup(self):
        self.component_with_lookup(); final,e=self.validate(); self.assertFalse(e,e)
        self.assertEqual(final['audit_status'],'COMPLETE')
        for key in ('cve_total','cve_unknown','cve_not_affected'): self.assertEqual(final['core_metrics'][key],0)
        self.r=final; _,e=self.validate(False); self.assertFalse(e,e)
    def test_27_unresolved_version_with_success(self):
        self.component_with_lookup(version=None,state='unknown'); self.invalid('unresolved SBOM component lacks')
    def test_28_declared_version_not_resolved(self):
        self.component_with_lookup(state='declared',version='^1.0'); self.invalid('unresolved SBOM component lacks')
    def test_29_unresolved_identity(self):
        self.component_with_lookup(ecosystem=None,purl=None); self.invalid('unresolved SBOM component lacks')
    def test_30_blank_version(self):
        self.component_with_lookup(version='  '); self.invalid('unresolved SBOM component lacks')
    def test_31_wrong_phase_gap(self):
        self.component_with_lookup(version=None); self.gap(3,'component_unresolved',component_id='C1'); self.invalid('unresolved SBOM component lacks')
    def test_32_wrong_component_gap(self):
        self.component_with_lookup(version=None); self.r['sbom']['components'].append(dict(self.r['sbom']['components'][0],id='C2',version='1.0'))
        self.gap(4,'component_unresolved',component_id='C2'); self.invalid('unresolved SBOM component lacks')
    def test_33_unresolved_with_gap_is_valid_incomplete(self):
        self.component_with_lookup(version=None,state='unknown'); self.gap(4,'component_unresolved',component_id='C1')
        self.r['phase_results'][4]['status']='incomplete'; self.r['cve_lookups'][0]['gap_ids']=['G1']
        final,e=self.validate(); self.assertFalse(e,e); self.assertEqual(final['audit_status'],'INCOMPLETE')
        self.assertIn('component_unresolved',final['audit_status_reasons']); self.assertEqual(final['core_metrics']['cve_unknown'],0)
        self.r=final; _,e=self.validate(False); self.assertFalse(e,e)
    def test_34_unresolved_cannot_claim_complete(self):
        self.component_with_lookup(version=None,state='unknown'); self.gap(4,'component_unresolved',component_id='C1')
        final,e=self.validate(); self.assertFalse(e,e); self.r=final; self.r['audit_status']='COMPLETE'
        _,e=self.validate(False); self.assertTrue(any('audit_status inconsistent' in x or '/coverage_gaps violates maxItems' in x for x in e),e)


    def unit(self):
        return next(u for u in self.p['revisions'][0]['added_units'] if u['check_id']==CHECK)
    def test_35_negative_without_frozen_oracle(self):
        self.unit()['oracle']=None; self.invalid('lacks frozen oracle')
    def test_36_placeholder_oracle(self):
        self.unit()['oracle']['secure_criterion']='idem'; self.r['tests'][0]['expected']='idem'
        self.r['tests'][0]['oracle_sha256']=v.canonical_hash(self.unit()['oracle']); self.invalid('placeholder criterion')
    def test_37_oracle_hash_tampered(self):
        self.r['tests'][0]['oracle_sha256']='f'*64; self.invalid('digest differs')
    def test_38_oracle_controls_fail(self):
        self.r['tests'][0]['oracle_result']['controls_passed']=False; self.invalid('satisfied preconditions and controls')
    def test_39_negative_partial(self):
        self.r['tests'][0]['oracle_result']['scope_complete']=False; self.invalid('negative oracle requires complete')
    def test_40_oracle_outcome_conflict(self):
        self.r['tests'][0]['oracle_result']['outcome']='violation_observed'; self.invalid('outcome contradicts')
    def test_41_oracle_evidence_unlinked(self):
        self.r['tests'][0]['oracle_result']['evidence_ids']=['missing']; self.invalid('oracle evidence outside test')
    def test_42_triage_without_oracle_valid_incomplete(self):
        self.unit()['oracle']=None
        self.r['tests'][0].update(status='inconclusive',oracle_sha256=None,oracle_result=None)
        self.gap(3,'oracle_missing',check_id=CHECK,target_id='T1')
        row=next(x for x in self.r['coverage'] if x['check_id']==CHECK); row.update(status='coverage_gap',partial=True,gap_ids=['G1'])
        self.r['phase_results'][3]['status']='incomplete'
        final,e=self.validate(); self.assertFalse(e,e); self.assertEqual(final['audit_status'],'INCOMPLETE')
    def trust_review(self):
        trust=self.r['trust_model']; trust.update(initial_repo_trust='hostile',trust_review_decision_id='D3',trust_review_evidence_ids=['E1'],rationale='Synthetic origin, scripts and dependencies reviewed')
        d=dict(self.d['decisions'][0],id='D3',kind='trust_review',mode='semi_trusted',decided_at=LATER,trust_review_sha256=v.trust_review_hash(trust,SNAP,{'E1':self.r['evidence'][0]}))
        self.d['decisions'].append(d)
        return d
    def test_43_reclassification_without_decision(self):
        self.r['trust_model']['initial_repo_trust']='hostile'; self.invalid('no matching approved external decision')
    def test_44_reclassification_valid(self):
        self.trust_review(); final,e=self.validate(); self.assertFalse(e,e); self.assertEqual(final['audit_status'],'COMPLETE')
    def test_45_reclassification_changed_evidence(self):
        self.trust_review(); self.r['evidence'][0]['description']='Changed evidence'; self.invalid('trust review differs')
    def test_46_reclassification_predates_evidence(self):
        d=self.trust_review();d['decided_at']=TIME; self.invalid('predates its evidence')
    def test_47_dynamic_after_review(self):
        self.trust_review()
        self.r['scope']['operations_allowed'].append('dynamic')
        for d in self.d['decisions']: d['scope_sha256']=v.canonical_hash({k:x for k,x in self.r['scope'].items() if k!='authorization_id'})
        self.r['trust_model']['controls']=[dict(id=i,status='verified',rationale='Synthetic control',evidence_ids=['E1']) for i in sorted(v.MIN_CONTROLS)]
        self.r['dynamic_phase']='COMPLETED'; self.r['phase_results'][6]['status']='complete'
        self.unit()['oracle']=fixture_oracle(method='dynamic')
        self.r['tests'][0].update(method='dynamic',started_at=LATER,finished_at=LATER,fixture='Synthetic fixture',budget='bounded',controls=sorted(v.MIN_CONTROLS),cleanup='verified',oracle_sha256=v.canonical_hash(self.unit()['oracle']))
        final,e=self.validate(); self.assertFalse(e,e);self.assertEqual(final['audit_status'],'COMPLETE')
        self.r['tests'][0]['started_at']=TIME;self.invalid('dynamic test predates trust review')
    def test_48_oracle_expected_mismatch(self):
        self.r['tests'][0]['expected']='idem';self.invalid('test expected differs')

    def template_request(self):
        return dict(template_id='FILES',check_id=CHECK,target_id='T1',method='static',parameters={
            'resource':'private synthetic file handler', 'policy_source':'fixture policy root boundary',
            'scope':'all resolved fixture paths and authorization branches',
            'violation_case':'out-of-root synthetic canary is returned',
            'allowed_case':'authorized in-root synthetic canary is returned'})
    def use_template(self):
        lib,_=v.load(ROOT/'oracle-library.json')
        o=v.materialize_oracle(lib,**self.template_request()); self.unit()['oracle']=o
        self.r['tests'][0].update(expected=o['secure_criterion'],oracle_sha256=v.canonical_hash(o))
        return o
    def test_64_template_materialization(self):
        self.use_template(); final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['audit_status'],'COMPLETE')
    def test_65_template_tampering(self):
        o=self.use_template();o['secure_criterion']='Modified criterion after rendering';self.r['tests'][0].update(expected=o['secure_criterion'],oracle_sha256=v.canonical_hash(o));self.invalid('template oracle differs')
    def test_66_wrong_family(self):
        lib,_=v.load(ROOT/'oracle-library.json'); req=self.template_request();req['template_id']='CRYPTO'
        with self.assertRaises(ValueError):v.materialize_oracle(lib,**req)
    def test_67_placeholder_parameter(self):
        lib,_=v.load(ROOT/'oracle-library.json');req=self.template_request();req['parameters']['scope']='idem'
        with self.assertRaises(ValueError):v.materialize_oracle(lib,**req)
    def test_68_wrong_method(self):
        lib,_=v.load(ROOT/'oracle-library.json');req=self.template_request();req['method']='dependency'
        with self.assertRaises(ValueError):v.materialize_oracle(lib,**req)
    def test_69_missing_batch(self):
        self.d['decisions']=[d for d in self.d['decisions'] if d['kind']!='plan'];_,e=self.validate(reapprove=False);self.assertTrue(any('lacks approved plan batch' in x for x in e),e)
    def test_70_batch_tampered(self):
        self.unit()['rationale']='Changed after approval';_,e=self.validate(reapprove=False);self.assertTrue(any('plan approval digest mismatch' in x for x in e),e)
    def test_71_batch_after_test(self):
        next(d for d in self.d['decisions'] if d['kind']=='plan')['decided_at']=LATER;_,e=self.validate(reapprove=False);self.assertTrue(any('test predates plan batch' in x for x in e),e)
    def test_72_batch_rejected(self):
        next(d for d in self.d['decisions'] if d['kind']=='plan')['approved']=False;_,e=self.validate(reapprove=False);self.assertTrue(any('lacks approved plan batch' in x for x in e),e)
    def static_scope(self):
        self.r['scope']['assessment_mode']='static_only'
        for d in self.d['decisions']:d['scope_sha256']=v.canonical_hash({k:x for k,x in self.r['scope'].items() if k!='authorization_id'})
        u=next(u for u in self.p['revisions'][0]['added_units'] if u['check_id']=='DT-26')
        u.update(applicability='applicable',rationale='Dynamic behavior requires fixture; excluded by static scope',scope_excluded=True,oracle=fixture_oracle('DT-26','dynamic'))
        self.gap(6,'scope_excluded_dynamic',check_id='DT-26',target_id='T1')
        row=next(x for x in self.r['coverage'] if x['check_id']=='DT-26');row.update(status='coverage_gap',gap_ids=['G1'],partial=True)
        self.r['dynamic_phase']='NOT_RUN';self.r['phase_results'][6]['status']='not_run'
    def test_73_static_scope_complete_global_incomplete(self):
        self.static_scope(); final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['audit_status'],'INCOMPLETE');self.assertEqual(final['scope_completion']['status'],'COMPLETE');self.assertEqual(final['scope_completion']['excluded_units'],1);self.assertEqual(final['scope_completion']['percentage'],100);self.assertEqual(final['core_metrics']['coverage_units']['percentage'],50);self.r=final;_,e=self.validate(False);self.assertFalse(e,e)
    def test_74_scope_excluded_not_applicable(self):
        self.static_scope();row=next(x for x in self.r['coverage'] if x['check_id']=='DT-26');row.update(status='not_applicable',partial=False,applicability_evidence_ids=['E1']);self.invalid('scope exclusion must remain uncovered')
    def test_75_unapproved_scope_gap(self):
        self.static_scope();next(u for u in self.p['revisions'][0]['added_units'] if u['check_id']=='DT-26').pop('scope_excluded');self.invalid('scope gap not tied')
    def test_76_scope_cannot_hide_supply_gap(self):
        self.static_scope();self.component_with_lookup(version=None);g=dict(id='G2',phase=4,category='component_unresolved',check_id=None,target_id=None,component_id='C1',reason='fixture gap',impact='fixture incomplete',resolution=None,accepted_by_human=False,acceptance_decision_id=None);self.r['coverage_gaps'].append(g);self.r['phase_results'][4]['gap_ids'].append('G2');final,e=self.validate();self.assertFalse(e,e);self.assertEqual(final['scope_completion']['status'],'INCOMPLETE')
    def test_77_scope_metrics_tamper(self):
        self.static_scope();self.r,e=self.validate();self.assertFalse(e,e);self.r['scope_completion']['excluded_units']=0;_,e=self.validate(False);self.assertTrue(any('scope_completion differs' in x for x in e),e)
    def test_78_exclusion_full_mode_rejected(self):
        self.static_scope();self.r['scope']['assessment_mode']='full';self.invalid('scope exclusion requires')
    def test_79_static_scope_does_not_allow_dynamic(self):
        self.static_scope();self.r['scope']['operations_allowed'].append('dynamic');self.invalid('static-only scope cannot')
    def test_80_batch_render_cli(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'requests.json';p.write_text(json.dumps([self.template_request()]));proc=subprocess.run([sys.executable,str(ROOT/'validate-audit.py'),'--materialize-oracles',str(p)],capture_output=True,text=True);self.assertEqual(proc.returncode,0,proc.stderr);o=json.loads(proc.stdout)[0];self.assertEqual(o['oracle_sha256'],v.canonical_hash(o['oracle']))
    def test_81_plan_digest_cli(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'plan.json';p.write_text(json.dumps(self.p));proc=subprocess.run([sys.executable,str(ROOT/'validate-audit.py'),'--plan-digest',str(p)],capture_output=True,text=True);self.assertEqual(proc.returncode,0,proc.stderr);self.assertEqual(json.loads(proc.stdout)[0]['plan_prefix_sha256'],v.plan_prefix_hash(self.p,0))

    def test_82_conflicting_batch_decisions(self):
        d=next(d for d in self.d['decisions'] if d['kind']=='plan');self.d['decisions'].append(dict(d,id='REJECT-0',approved=False));_,e=self.validate(reapprove=False);self.assertTrue(any('conflicting or duplicate plan batch' in x for x in e),e)
    def test_83_scope_exclusion_cannot_hide_started_test(self):
        self.static_scope();self.unit().update(scope_excluded=True,oracle=fixture_oracle(method='dynamic'));self.invalid('started test on scope-excluded unit')
    def test_84_template_library_tampering(self):
        import shutil
        catalog,_=v.load(ROOT/'catalog-index.json')
        with tempfile.TemporaryDirectory() as td:
            dst=pathlib.Path(td);shutil.copytree(ROOT/'references',dst/'references');shutil.copy2(ROOT/'oracle-library.json',dst/'oracle-library.json')
            (dst/'oracle-library.json').write_bytes((dst/'oracle-library.json').read_bytes()+b' ')
            self.assertTrue(any('oracle library hash/version mismatch' in e for e in v.verify_catalog(catalog,dst)))
    def test_85_approved_prefix_survives_new_revision(self):
        initial=v.plan_prefix_hash(self.p,0);self.p['revisions'].append(dict(revision=1,recorded_at=LATER,reason='additional work',added_units=[],added_cve_queries=[]));self.assertEqual(initial,v.plan_prefix_hash(self.p,0));self.assertNotEqual(initial,v.plan_prefix_hash(self.p,1))
    def test_86_template_bound_to_target(self):
        o=self.use_template();o['coverage_scope']='T2 | '+o['template_binding']['parameters']['scope'];self.r['tests'][0]['oracle_sha256']=v.canonical_hash(o);self.invalid('template oracle differs')
    def test_87_template_list_cli(self):
        proc=subprocess.run([sys.executable,str(ROOT/'validate-audit.py'),'--oracle-template','all'],capture_output=True,text=True);self.assertEqual(proc.returncode,0,proc.stderr);self.assertIn('FILES',json.loads(proc.stdout))

class Inputs(unittest.TestCase):
    def read_bytes(self, data):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'input.json';p.write_bytes(data);return v.load(p)
    def test_49_duplicate_keys(self):
        with self.assertRaises(ValueError):self.read_bytes(b'{"a":1,"a":2}')
    def test_50_malformed(self):
        with self.assertRaises(ValueError):self.read_bytes(b'{"a":')
    def test_51_nonfinite_literals(self):
        for x in (b'NaN',b'Infinity',b'-Infinity'):
            with self.subTest(x=x),self.assertRaises(ValueError):self.read_bytes(x)
    def test_52_nonfinite_exponents(self):
        for x in (b'1e999',b'-1e999'):
            with self.subTest(x=x),self.assertRaises(ValueError):self.read_bytes(x)
    def test_53_size_limit(self):
        with mock.patch.object(v,'MAX_BYTES',8),self.assertRaises(ValueError):self.read_bytes(b' '*9)
    def test_54_crlf_raw_hash(self):
        a=b'{"a":1}\n';b=b'{"a":1}\r\n';x,h1=self.read_bytes(a);y,h2=self.read_bytes(b)
        self.assertEqual(x,y);self.assertNotEqual(h1,h2)
    def test_55_bom_raw_hash(self):
        a=b'{"a":1}';b=b'\xef\xbb\xbf'+a;x,h1=self.read_bytes(a);y,h2=self.read_bytes(b)
        self.assertEqual(x,y);self.assertNotEqual(h1,h2)
    def test_56_timestamp_fractional(self):
        for frac in ('1','12','123','1234','12345','123456'):
            with self.subTest(frac=frac):self.assertIsNotNone(v.time('2026-11-30T10:00:00.'+frac+'Z').tzinfo)
    def test_57_reference_hash(self):
        import shutil
        catalog,_=v.load(ROOT/'catalog-index.json')
        self.assertFalse(v.verify_catalog(catalog))
        with tempfile.TemporaryDirectory() as td:
            dst=pathlib.Path(td);shutil.copytree(ROOT/'references',dst/'references');shutil.copy2(ROOT/'oracle-library.json',dst/'oracle-library.json')
            p=dst/next(iter(catalog['reference_files']));p.write_bytes(p.read_bytes()+b' ')
            self.assertTrue(any('hash mismatch' in e for e in v.verify_catalog(catalog,dst)))
    def test_58_reference_missing(self):
        import shutil
        catalog,_=v.load(ROOT/'catalog-index.json')
        with tempfile.TemporaryDirectory() as td:
            dst=pathlib.Path(td);shutil.copytree(ROOT/'references',dst/'references');shutil.copy2(ROOT/'oracle-library.json',dst/'oracle-library.json')
            (dst/next(iter(catalog['reference_files']))).unlink()
            self.assertTrue(v.verify_catalog(catalog,dst))
    def test_59_skill_byte_hash(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'SKILL.md';raw=(ROOT/'SKILL.md').read_bytes();p.write_bytes(raw);_,h=v.load_bytes(p)
            p.write_bytes(raw.replace(b'\n',b'\r\n'));self.assertNotEqual(h,v.load_bytes(p)[1])
            p.write_bytes(b'\xef\xbb\xbf'+raw);self.assertNotEqual(h,v.load_bytes(p)[1])


    def test_60_package_cli(self):
        proc=subprocess.run([sys.executable,str(ROOT/'validate-audit.py'),'--verify-package'],capture_output=True,text=True)
        self.assertEqual(proc.returncode,0,proc.stderr);self.assertIn('catalog_sha256:',proc.stdout)
    def test_61_catalog_list_cli(self):
        proc=subprocess.run([sys.executable,str(ROOT/'validate-audit.py'),'--catalog-list','all'],capture_output=True,text=True)
        self.assertEqual(proc.returncode,0,proc.stderr);self.assertEqual(len(proc.stdout.splitlines()),472)
    @unittest.skipUnless(sys.platform=='linux','Linux custody reference')
    def test_62_custody_modes_and_links(self):
        import os
        spec=importlib.util.spec_from_file_location('host_preflight',ROOT/'host-preflight.py');host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/'file';p.write_text('synthetic');p.chmod(0o600)
            self.assertIsNone(host.check_entry(p,os.geteuid()))
            p.chmod(0o666);self.assertIn('write permission',host.check_entry(p,os.geteuid()))
            link=p.with_name('link');link.symlink_to(p);self.assertIn('not a regular',host.check_entry(link,os.geteuid()))
    @unittest.skipUnless(sys.platform=='linux','Linux custody reference')
    def test_63_custody_same_uid_blocked(self):
        import os
        proc=subprocess.run([sys.executable,str(ROOT/'host-preflight.py'),'--package',str(ROOT),'--custody',str(ROOT),'--agent-uid',str(os.geteuid())],capture_output=True,text=True)
        self.assertEqual(proc.returncode,1);self.assertIn('distinct unprivileged UIDs',proc.stderr)

    def test_64_custody_external_verification(self):
        spec=importlib.util.spec_from_file_location('host_preflight',ROOT/'host-preflight.py');host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)
        from contextlib import redirect_stderr
        from io import StringIO
        for platform in ('win32','darwin','linux'):
            with self.subTest(platform=platform), mock.patch.object(host.sys,'platform',platform), mock.patch.object(host.sys,'argv',['host-preflight.py','--package',str(ROOT),'--custody',str(ROOT)]), redirect_stderr(StringIO()) as output:
                self.assertEqual(host.main(),2)
                self.assertIn('EXTERNAL VERIFICATION REQUIRED',output.getvalue())

class ManagedPlatforms(unittest.TestCase):
    def test_module_catalog_consistency(self):
        import re
        catalog,_=v.load(ROOT/'catalog-index.json')
        library,_=v.load(ROOT/'oracle-library.json')
        rows=[row for row in catalog['checks'] if row['section']=='3.22']
        ids=re.findall(r'^\| ([A-Z]+-\d{2}) \|', (ROOT/'references/21-managed-platforms.md').read_text(encoding='utf-8'), re.M)
        self.assertEqual(len(rows),84)
        self.assertEqual([row['id'] for row in rows],ids)
        self.assertEqual(len(set(ids)),84)
        for row in rows:
            with self.subTest(check=row['id']):
                self.assertEqual(row['id'],row['canonical_id'])
                self.assertEqual(row['reference'],'references/21-managed-platforms.md')
                self.assertEqual(row['oracle_policy'],'target_specific_required')
                self.assertTrue(row['oracle_template_candidates'])
                for candidate in row['oracle_template_candidates']:
                    self.assertIn(row['id'],library['templates'][candidate]['candidate_check_ids'])
        self.assertFalse(v.verify_catalog(catalog))

    def test_module_catalog_cli(self):
        proc=subprocess.run([sys.executable,str(ROOT/'validate-audit.py'),'--catalog-list','3.22'],capture_output=True,text=True)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(len(proc.stdout.splitlines()),85)
        self.assertIn('VER-01',proc.stdout)
        self.assertIn('XPL-01',proc.stdout)

    def test_new_checks_materialize(self):
        catalog,_=v.load(ROOT/'catalog-index.json');library,_=v.load(ROOT/'oracle-library.json')
        params=dict(resource='synthetic platform resource',policy_source='synthetic policy fixture',scope='single authorized fixture operation',violation_case='fixture forbidden effect occurs',allowed_case='fixture authorized effect occurs')
        for row in catalog['checks']:
            if row['section']!='3.22':continue
            with self.subTest(check=row['id']):
                o=v.materialize_oracle(library,row['oracle_template_candidates'][0],row['id'],'T1','static',params)
                self.assertEqual(o['reference_id'],row['id'])
                self.assertNotEqual(o['violation_criterion'],o['secure_criterion'])
                self.assertEqual(o['template_binding']['parameters'],params)

    def test_new_check_in_report(self):
        r,p,d=build();library,_=v.load(ROOT/'oracle-library.json')
        check='VER-01';params=dict(resource='synthetic preview access',policy_source='synthetic preview access policy',scope='synthetic protected preview for two identities',violation_case='anonymous fixture identity reads restricted preview',allowed_case='authorized fixture identity reads preview')
        o=v.materialize_oracle(library,'AUTHZ',check,'T1','static',params)
        next(u for u in p['revisions'][0]['added_units'] if u['check_id']==check).update(applicability='applicable',rationale='Synthetic preview property applies',oracle=o)
        t=dict(r['tests'][0],id='X2',check_id=check,hypothesis='Synthetic preview access',expected=o['secure_criterion'],observed='Synthetic anonymous access denied and authorized control allowed',oracle_sha256=v.canonical_hash(o))
        r['tests'].append(t)
        next(c for c in r['coverage'] if c['check_id']==check).update(status='not_detected',test_ids=['X2'],rationale='Synthetic preview access negative')
        approve_batches(p,d);h=v.canonical_hash(p);r['check_manifest']['plan_sha256']=h
        final,errors=v.validate(r,p,h,d,None,True)
        self.assertFalse(errors,errors);self.assertEqual(final['core_metrics']['coverage_units']['planned_applicable'],2)
        self.assertEqual(final['audit_status'],'COMPLETE')

    def test_new_check_omission_rejected(self):
        r,p,d=build()
        p['revisions'][0]['added_units']=[u for u in p['revisions'][0]['added_units'] if u['check_id']!='VER-01']
        r['coverage']=[c for c in r['coverage'] if c['check_id']!='VER-01']
        approve_batches(p,d);h=v.canonical_hash(p);r['check_manifest']['plan_sha256']=h
        _,errors=v.validate(r,p,h,d,None,True)
        self.assertTrue(any('plan omits catalog checks' in x for x in errors),errors)

    def test_deployment_not_observed_remains_gap(self):
        r,p,d=build();check='REN-02'
        next(u for u in p['revisions'][0]['added_units'] if u['check_id']==check).update(applicability='applicable',rationale='Synthetic service identified, deployed exposure not observed')
        next(c for c in r['coverage'] if c['check_id']==check).update(status='coverage_gap',partial=True,gap_ids=['G1'],rationale='Synthetic deployed configuration unavailable')
        r['coverage_gaps'].append(dict(id='G1',phase=3,category='deployment_not_observed',check_id=check,target_id='T1',component_id=None,reason='Synthetic deployment settings unavailable',impact='Effective exposure unresolved',resolution=None,accepted_by_human=False,acceptance_decision_id=None))
        r['phase_results'][3].update(status='incomplete',gap_ids=['G1'])
        approve_batches(p,d);h=v.canonical_hash(p);r['check_manifest']['plan_sha256']=h
        final,errors=v.validate(r,p,h,d,None,True)
        self.assertFalse(errors,errors);self.assertEqual(final['audit_status'],'INCOMPLETE')
        self.assertEqual(final['core_metrics']['coverage_units']['planned_applicable'],2)
        self.assertEqual(final['scope_completion']['status'],'INCOMPLETE')

if __name__=='__main__':unittest.main(verbosity=2)
