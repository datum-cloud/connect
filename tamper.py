import subprocess,sys,shutil
base='.'
def run(name,path,old,new,pkg,pattern):
    s=open(path).read()
    assert old in s,(name,old)
    open(path,'w').write(s.replace(old,new,1))
    try:
        r=subprocess.run(['go','test','-count=1',pkg,'-run',pattern],capture_output=True,text=True)
        fails=sorted(set(l.split()[2] for l in r.stdout.splitlines() if l.startswith('--- FAIL')))
        print(name,'=>','FAILS' if r.returncode!=0 else 'STILL PASSES',fails)
    finally:
        open(path,'w').write(s)
ds='internal/endpoints/demand_serving.go'
run('since rule restored',ds,'snapshot.selected.IdentityOnly = true','snapshot.selected.CurrentSince = s.now()','./internal/controller','Restart|Drain|ReadyFromTheReport|Retry')
run('persisted withdrawn ignored',ds,'case withdrawn || hasServed(endpoint):','case hasServed(endpoint):','./internal/controller','Withdrawal')
run('early publish w/o evidence',ds,'case state != nil && state.Capacity != nil && assigned.Cell != "" && state.Capacity.Assignment == assigned:','case assigned.Cell != "":','./internal/controller','NoEarly')
run('metadata watch',  'internal/endpoints/engine.go','object(gvk, "", ""), handler.TypedEnqueueRequestsFromMapFunc(s.byFullName)','metadataOf(gvk), handler.TypedEnqueueRequestsFromMapFunc(s.byName)','./internal/endpoints','TestProjectKinds')
run('withdraw reads cache','internal/endpoints/resources.go','		reader = d.liveReader()','		reader = d.projectReader()','./internal/endpoints','TestWithdrawalReadsLive')
run('removal reads cache','internal/endpoints/resources.go','removeRead(ctx, d.liveReader(), d.Project, endpoint, object(recordGVK, endpoint.Namespace, endpoint.Name+"-challenge"))','removeRead(ctx, d.projectReader(), d.Project, endpoint, object(recordGVK, endpoint.Namespace, endpoint.Name+"-challenge"))','./internal/endpoints','TestRemovalChecks')
run('drain route check reads cache',ds,'err := driver.liveReader().Get(','err := driver.projectReader().Get(','./internal/endpoints','TestDemand')
run('no AlreadyExists retry','internal/endpoints/resources.go','!apierrors.IsAlreadyExists(err) || !retry','true','./internal/endpoints','TestEnsureRetries')
run('expiring skips evidence',ds,'''	state, cell := s.observeDemand(ctx, endpoint)
	track := s.tracker.get(endpoint.UID)''','''	if expiring {
		return s.demandNotReady(ctx, endpoint, "CertificateExpiring", certificateErr)
	}
	state, cell := s.observeDemand(ctx, endpoint)
	track := s.tracker.get(endpoint.UID)''','./internal/controller','Expiring')
run('kick drops overflow','internal/endpoints/engine.go','		s.kickBacklog.add(name)','		_ = name','./internal/endpoints','TestKickOverflow')
