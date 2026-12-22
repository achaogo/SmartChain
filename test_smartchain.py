import unittest
from types import SimpleNamespace
import socket
from warm import Pool, frontend, tunnel, header
from engine import Core, config,inputs
from scheduler import pick,score,summary,quick_start,shortlist
from smartchain import export,switch
from unittest.mock import Mock,call
from tempfile import TemporaryDirectory
from pathlib import Path

class Fixture:
    data=({'dns':{},'rules':['GEOSITE,cn,DIRECT','DOMAIN-SUFFIX,openai.com,GPT-链式','MATCH,其余流量']},
          {'N01':{},'N02':{},'N03':{}},{'type':'socks5'})
    def probe(self,n):
        return {'node':n,'ok':n!='N03','ms':{'N01':150,'N02':160,'N03':1}[n]}
    def trace(self,n):
        return {'ip':'192.0.2.1'}

class Tests(unittest.TestCase):
    def test_header_keeps_payload(self):
        a,b=socket.socketpair()
        with a,b:
            a.sendall(b'CONNECT x:443 HTTP/1.1\r\n\r\nTLS')
            b.settimeout(1)
            self.assertEqual(header(b)[0],b'CONNECT x:443 HTTP/1.1')
            self.assertEqual(b.recv(3),b'TLS')
            self.assertEqual(b.gettimeout(),1)

    def test_header_bound(self):
        a,b=socket.socketpair()
        with a,b:
            a.sendall(b'x'*8192)
            with self.assertRaises(ValueError):
                header(b)

    def test_audit_closed_on_error(self):
        live=Mock()
        live.trace.side_effect=TimeoutError
        with self.assertRaises(TimeoutError):
            Core.verify(live,'N01','192.0.2.1')
        self.assertEqual(live.choose.call_args_list,[call('N01','AUDIT'),call('REJECT','AUDIT')])

    def test_audit_not_user_path(self):
        c=Core('dummy','.',Fixture.data,18000,'user-password')
        main,audit=c.cfg['listeners']
        self.assertNotEqual(main['users'],audit['users'])
        self.assertEqual(c.cfg['rules'],['IN-NAME,probe-AUDIT,AUDIT','MATCH,BEST'])
        self.assertTrue(all(g['proxies'][0]=='REJECT' for g in c.cfg['proxy-groups']))

    def test_block(self):
        c=Mock()
        Core.block(c)
        self.assertEqual(c.mock_calls,[call.choose('REJECT'),call.call('/connections',close=True)])

    def test_shortlist_untrusted(self):
        with TemporaryDirectory() as work:
            Path(work,'recent.json').write_text('{"winner":"DIRECT","exit_after":true,"nodes":3}')
            self.assertNotIn('DIRECT',shortlist(work,Fixture.data[1]))
            live=Mock()
            live.verify.return_value=False
            self.assertIsNone(quick_start(Fixture(),live,'192.0.2.1',work))
            live.choose.assert_not_called()
            live.verify.side_effect=lambda n,ip:n=='N02'
            self.assertEqual(quick_start(Fixture(),live,'192.0.2.1',work),'N02')

    def test_frontend_auth_and_reject(self):
        with frontend(None,[],0,'testpass') as p:
            self.assertFalse(p.enabled)
            with self.assertRaises(ConnectionError):
                tunnel(p.listen_port,'bad',b'www.example.invalid:443')
            with self.assertRaises(ConnectionError):
                tunnel(p.listen_port,'testpass',b'www.example.invalid:443')

    def test_pool_invalidation(self):
        p=Pool(None,['www.example.invalid'])
        p.reset(True)
        a,b=socket.socketpair()
        with a,b:
            p.ready[b'www.example.invalid:443']=(0,a)
            p.reset()
            self.assertEqual(a.fileno(),-1)
            self.assertFalse(p.enabled)

    def test_fail_closed(self):
        f=Fixture()
        f.trace=lambda n:{}
        self.assertIsNone(pick(f,'192.0.2.1')[0])

    def test_fastest(self):
        self.assertEqual(pick(Fixture(),'192.0.2.1')[0],'N01')

    def test_hysteresis(self):
        self.assertEqual(pick(Fixture(),'192.0.2.1','N02')[0],'N02')

    def test_wrong_exit(self):
        f=Fixture()
        f.trace=lambda n:{'ip':'192.0.2.1' if n=='N02' else '192.0.2.2'}
        self.assertEqual(pick(f,'192.0.2.1')[0],'N02')

    def test_failures(self):
        self.assertGreater(score([{'ok':False},{'ok':True,'ms':5}]),score([{'ok':True,'ms':500}]))
        self.assertIsNone(summary([{'ok':False}])['median_ms'])

    def test_routes(self):
        d=config(Fixture.data,'secret',{'BEST':12345},12346,True)
        self.assertEqual(d['rules'],['MATCH,BEST'])
        self.assertEqual(d['proxy-groups'][0]['proxies'],['REJECT','N01','N02','N03'])
        self.assertTrue(all(x['listen']=='127.0.0.1' and x['users'] for x in d['listeners']))
        for x in d['proxies']:
            if x.get('type')=='socks5':
                self.assertEqual(x['dialer-proxy'],'IN-'+x['name'])

    def test_export(self):
        n,rows=pick(Fixture(),'192.0.2.1')
        r={'winner':n,'qualification':rows,'exit_after':True,'nodes':3}
        d=export(Fixture.data,r)
        self.assertEqual(d['proxy-groups'][0]['proxies'],['N01','N02'])
        self.assertEqual(d['rules'][0],'DOMAIN-SUFFIX,openai.com,GPT-链式')
        r['exit_after']=False
        with self.assertRaises(ValueError):
            export(Fixture.data,r)

    def test_reject_weakened_tls(self):
        from unittest.mock import patch
        p={'exclude-filter':'^skip','payload':[{'name':'node','type':'anytls','sni':'example.invalid',
                                                 'password':'placeholder','skip-cert-verify':True}]}
        with patch('engine.read',return_value={'proxy-providers':{'p':p},'proxies':[{'type':'socks5','dialer-proxy':'a'}]}):
            with self.assertRaises(ValueError):
                inputs('unused')
