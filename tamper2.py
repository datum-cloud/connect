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
run('drain route check reads cache',ds,'err := driver.liveReader().Get(','err := driver.projectReader().Get(','./internal/endpoints','TestDrainReads')
