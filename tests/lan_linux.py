"""Run as root on Linux after building both binaries. All networking is inside test namespaces."""
import ipaddress, json, os, pathlib, subprocess as sp, tempfile, time

root = pathlib.Path(__file__).resolve().parents[1]
prefix = "nbtest%d-" % os.getpid()
procs, spaces, logs = [], [], []
def command(ns, *args):
    return ["ip", "netns", "exec", prefix+ns, *args]

def run(ns, *args, data=None):
    return sp.check_output(command(ns,*args), text=True, input=data).strip()

def launch(ns, *args, password=False):
    log = work / (ns+".log")
    logs.append(log)
    with log.open("a") as file:
        env = os.environ.copy()
        env.pop("NETBRIDGE_PASSWORD",None)
        if password:
            env["NETBRIDGE_PASSWORD"] = "test-bridge"
        p = sp.Popen(command(ns,*args), env=env, stdout=file, stderr=sp.STDOUT)
    procs.append(p)
    return p

def link(a,b,name1,name2,ip1,ip2):
    run(a,"ip","link","add",name1,"type","veth","peer","name",name2,"netns",prefix+b)
    for ns,dev,addr in [(a,name1,ip1),(b,name2,ip2)]:
        run(ns,"ip","addr","add",addr,"dev",dev)
        run(ns,"ip","link","set",dev,"up")

def api(ns,path="status",body=None):
    args=["curl","--noproxy","*","-sS","--max-time","20"]
    if body is not None:
        args += ["-H","Content-Type: application/json","-d","@-"]
    return json.loads(run(ns,*args,"http://127.0.0.1:47210/api/"+path,data=json.dumps(body)))

def wait(fn):
    end=time.monotonic()+20
    while time.monotonic()<end:
        if fn():return
        time.sleep(.25)
    raise TimeoutError("condition failed")

device = """
import socket,sys,threading
def response(data, addr):
    marker = sys.argv[1].encode()+b':' if data == b'who:' else b''
    return data + marker + addr[0].encode()
def echo(udp):
    s=socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.bind(('',9000))
    if not udp:s.listen()
    while True:
        if udp:
            b,addr=s.recvfrom(2048)
            s.sendto(response(b,addr),addr)
        else:
            c,addr=s.accept()
            with c:c.sendall(response(c.recv(1024),addr))
threading.Thread(target=echo,args=(True,),daemon=True).start()
echo(False)
"""
client = """
import socket,sys
for kind in [socket.SOCK_STREAM,socket.SOCK_DGRAM]:
    s=socket.socket(type=kind)
    s.settimeout(5)
    s.connect((sys.argv[1]+'.10',9000))
    s.sendall(b'who:' if len(sys.argv)>2 else b'echo:')
    msg=s.recv(1024)
    expected='who:'+sys.argv[2]+':'+sys.argv[3] if len(sys.argv)>2 else 'echo:'+sys.argv[1]+'.1'
    assert msg==expected.encode(),msg
    print('TCP' if kind==socket.SOCK_STREAM else 'UDP',msg.decode())
    s.close()
"""

def check():
    for n,other in [('a','192.168.22'),('b','192.168.11')]:
        status=api(n)["networks"][0]
        print(n,status["virtualIp"],status["peers"][0]["path"],status["routes"],flush=True)
        run(n,"ping","-W","3","-i","0.2","-c","2",status["peers"][0]["virtualIp"])
        run(n,"ping","-W","3","-i","0.2","-c","2",other+".10")
        print(n,"->",other+".10 ICMP OK",run(n,"python3","-c",client,other),flush=True)

def mapped(n, real):
    s=api(n)["networks"][0]
    if not s["peers"] or not s["peers"][0]["online"]:return None
    p=s["peers"][0]
    if real not in p["subnets"]:return None
    access=p["accessSubnets"][p["subnets"].index(real)]
    if not access or access==real or access not in s["routes"]:return None
    prefix=ipaddress.IPv4Network(access)
    assert prefix.prefixlen==24 and not prefix.overlaps(ipaddress.IPv4Network(real))
    return str(prefix.network_address).rsplit(".",1)[0]

def same_lan():
    # Both sides have exactly the same real client and device addresses.
    real="192.168.1.0/24"
    for n in ("a","b"):
        run(n,"ip","addr","add","192.168.1.1/24","dev","lan")
        run("d"+n,"ip","addr","add","192.168.1.10/24","dev","eth0")
    wait(lambda: all(mapped(n,real) for n in ("a","b")))
    for n,other in [("a","b"),("b","a")]:
        view=mapped(n,real)
        for dest,owner,dev in [("192.168.1",n,"lan"),(view,other,"netbridge0")]:
            assert 'dev '+dev+' ' in run(n,"ip","route","get",dest+".10")
            run(n,"ping","-W","3","-c","1",dest+".10")
            print(n,"->",dest+".10",run(n,"python3","-c",client,dest,owner,"192.168.1.1"),flush=True)
    for n in ("a","b"):
        run(n,"ip","addr","del","192.168.1.1/24","dev","lan")
        run("d"+n,"ip","addr","del","192.168.1.10/24","dev","eth0")
    wait(lambda: all(api(n)["networks"][0]["routes"]==[route] for n,route in
                     [("a","192.168.22.0/24"),("b","192.168.11.0/24")]))
    print("PASS identical 192.168.1.0/24, both devices .10, local and remote identity verified")

def test():
    for ns in ['s','a','b','da','db']:
        sp.check_call(["ip","netns","add",prefix+ns])
        spaces.append(ns)
        run(ns,"ip","link","set","lo","up")
    orig={}
    for n,net,i in [('a','192.168.11',0),('b','192.168.22',4)]:
        link('s',n,'wan'+n,'wan','198.18.0.%d/30'%(i+1),'198.18.0.%d/30'%(i+2))
        link(n,'d'+n,'lan','eth0',net+'.1/24',net+'.10/24')
        # Devices have NO default route and know nothing about the virtual network.
        assert not run("d"+n,"ip","route","show","default")
        run(n,"sysctl","-w","net.ipv4.ip_forward=0")
        run(n,"iptables","-P","FORWARD","DROP")
        orig[n]=run(n,"iptables","-S")
        launch('d'+n,"python3","-c",device,n)
    # A static route may cover an advertised /24 even without a matching local address.
    run("b","ip","route","add","192.168.10.0/23","via","198.18.0.5")
    server_args=(str(root/'build/netbridge-server-linux-amd64'),'-data',str(work/'server'),'-allow-create')
    srv=launch('s',*server_args,password=True)
    nodes={}
    for n in ['a','b']:
        nodes[n]=launch(n,str(root/'build/netbridge-linux-amd64'),'-config',str(work/n),'-no-window')
    wait(lambda: (work/'server/identity.json').exists() and 'SHA256=' in (work/'s.log').read_text())
    time.sleep(.4)
    for n,ip,net in [('a','198.18.0.1','192.168.11'),('b','198.18.0.5','192.168.22')]:
        assert api(n,'localnets')['subnets']==[net+'.0/24']
        req=dict(server=ip,password='wrong')
        r=api(n,'networks',req)
        assert r['pin'] in (work/'s.log').read_text()
        req['pin']=r['pin']
        assert '口令错误' in api(n,'networks',req)['error']
        assert not api(n)['networks']
        if n=='a':
            req.pop('password')
            req['create']=True
        else:
            req.pop('password')
            req['invite']=api('a','networks/main/invite',{})['code']
        result=api(n,'networks',req)
        assert 'ok' in result,result
        assert api(n)['networks'][0]['independent']
    def ready(n):
        s=api(n)['networks'][0]
        return s['peers'] and s['peers'][0]['online'] and s['routes']
    wait(lambda: ready('a') and mapped('b','192.168.11.0/24'))
    view=mapped('b','192.168.11.0/24')
    print('b mapped over existing static route',view,run('b','python3','-c',client,view,'a','192.168.11.1'),flush=True)
    assert 'via 198.18.0.5' in run('b','ip','route','get','192.168.11.10')
    run("b","ip","route","del","192.168.10.0/23","via","198.18.0.5")
    wait(lambda: ready('a') and api('b')['networks'][0]['routes']==['192.168.11.0/24'])
    assert not run('b','ip','route','show',view+'.0/24')
    print('PASS • existing route protected and automatic recovery')
    check()
    same_lan()
    # A second prefix on the physical LAN should appear and disappear automatically.
    run("da","ip","addr","add","192.168.33.10/24","dev","eth0")
    run("a","ip","addr","add","192.168.33.1/24","dev","lan")
    wait(lambda: "192.168.33.0/24" in api('b')['networks'][0]['routes'])
    run("b","ping","-W","3","-c","1","192.168.33.10")
    run("a","ip","addr","del","192.168.33.1/24","dev","lan")
    run("da","ip","addr","del","192.168.33.10/24","dev","eth0")
    wait(lambda: api('b')['networks'][0]['routes']==['192.168.11.0/24'])
    print('PASS • automatic discovery of added and removed LAN addresses')
    assert 'ok' in api('a','networks/main/subnets',{'subnets':[]})
    wait(lambda: not api('b')['networks'][0]['routes'])
    assert not run('b','ip','route','show','192.168.11.0/24')
    assert 'ok' in api('a','networks/main/subnets',{'autoShare':True})
    wait(lambda: ready('b'))
    # 给两端的传输地址增加直达路径，然后撤掉，验证切换及回退。
    def both(path):
        return all(api(n)["networks"][0]["peers"][0]["path"]==path for n in ("a","b"))
    assert both("relay")
    run("s","sysctl","-w","net.ipv4.ip_forward=1")
    run("a","ip","route","add","198.18.0.6/32","via","198.18.0.1")
    run("b","ip","route","add","198.18.0.2/32","via","198.18.0.5")
    wait(lambda: both("direct"))
    # 阻止发给服务器的 WireGuard 中继封包，保留端点验证。
    run("s","iptables","-I","INPUT","-p","udp","--dport","8756","-m","length","--length","69:65535","-j","DROP")
    check()
    same_lan()
    run("s","iptables","-D","INPUT","-p","udp","--dport","8756","-m","length","--length","69:65535","-j","DROP")
    run("s","sysctl","-w","net.ipv4.ip_forward=0")
    wait(lambda: both("relay"))
    check()
    vips=[api(n)['networks'][0]['virtualIp'] for n in ('a','b')]
    srv.terminate()
    assert srv.wait(timeout=10)==0
    wait(lambda: all(not api(n)['networks'][0]['running'] for n in ('a','b')))
    launch('s',*server_args)
    wait(lambda: ready('a') and ready('b'))
    assert vips==[api(n)['networks'][0]['virtualIp'] for n in ('a','b')]
    print('PASS • server restart without password, auto reconnect and stable addresses')
    check()
    for n,p in nodes.items():
        p.terminate()
        assert p.wait(timeout=10)==0
        assert run(n,'sysctl','-n','net.ipv4.conf.lan.forwarding')=='0'
        assert 'netbridge0' not in run(n,'ip','link')
        assert 'netbridge' not in run(n,'iptables-save').lower()
        assert run(n,'iptables','-S')==orig[n]
    print('PASS • relay, direct, relay fallback, both directions, device SNAT, subnet withdrawal, restoration and clean shutdown')

with tempfile.TemporaryDirectory() as tmp:
    work=pathlib.Path(tmp)
    try:
        test()
    except:
        for log in logs:
            print(log,log.read_text()[-2500:])
        raise
    finally:
        for p in reversed(procs):
            if p.poll() is None:p.terminate()
        for p in procs:
            try:p.wait(6)
            except sp.TimeoutExpired:p.kill();p.wait()
        for ns in reversed(spaces):
            sp.run(['ip','netns','del',prefix+ns],check=True)

