import json
import io
import sys
import tempfile
from pathlib import Path
from contextlib import redirect_stdout
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
import cup_ops
import coolify_ops

class CupTests(unittest.TestCase):
    def records(self, rows, refreshed=True):
        updates=[{**{k:r[k] for k in ('image','cup_server','in_use')},'type':'version','new_version':'2'} for r in rows if r['status']=='update_available']
        meta={'source':'Cup v3.6.0','last_updated':'2026-12-08T16:14:34Z','monitored':len(rows),'updates_available':len(updates),'in_use_updates':sum(r['in_use'] for r in updates),'errors':sum(r['status']=='error' for r in rows),'unknown':sum(r['status']=='unknown' for r in rows),'refresh_confirmed':refreshed}
        return [['meta',0,meta]]+[['image',i,r] for i,r in enumerate(rows)]+[['update',i,r] for i,r in enumerate(updates)]+[['end',0,[len(rows),len(updates)]]]

    def test_fixed_refresh_command_and_mapping(self):
        rows=[{'image':'example:latest','cup_server':name,'in_use':True,'status':'update_available'} for name in (None,'node-b','unknown-agent')]
        with patch('cup_ops.core.run',return_value={'exit_code':0,'projection_complete':True,'projection_records':self.records(rows)}) as run:
            scan=cup_ops.list_updates()
            self.assertEqual([r['host'] for r in scan['updates']],['paas-1','node-b',None])
            self.assertFalse(scan['host_mapping_complete'])
            self.assertEqual(scan['unmapped_servers'],['unknown-agent'])
            self.assertEqual(run.call_args.args,('paas-1',['python3','-c',cup_ops.PROBE,'0','cup-fixture','cup-fixture-net']))
            self.assertEqual(run.call_args.kwargs['timeout'],120)
            self.assertIsInstance(run.call_args.kwargs['projection'],cup_ops.core.ProjectedLines)
        self.assertLess(cup_ops.PROBE.index("base+'/refresh'"),cup_ops.PROBE.index("base+'/json'"))
        self.assertIn('NoRedirect',cup_ops.PROBE)
        compile(cup_ops.PROBE,'cup-probe','exec')
    def test_cached_read_never_refreshes_and_is_not_eligibility(self):
        row={'image':'example:latest','cup_server':None,'in_use':True,'status':'up_to_date'}
        expected=self.records([row],False)
        with patch('cup_ops.core.run',return_value={'exit_code':0,'projection_complete':True,'projection_records':expected}) as run:
            scan=cup_ops.read_cached_updates()
            self.assertEqual(run.call_args.args,('paas-1',['python3','-c',cup_ops.CACHED_PROBE,'0','cup-fixture','cup-fixture-net']))
            self.assertEqual(run.call_args.kwargs['timeout'],40)
        self.assertNotIn("base+'/refresh'",cup_ops.CACHED_PROBE)
        self.assertIn("base+'/json'",cup_ops.CACHED_PROBE)
        compile(cup_ops.CACHED_PROBE,'cup-cached-probe','exec')
        self.assertEqual(scan['last_updated'],expected[0][2]['last_updated'])
        self.assertFalse(scan['refresh_confirmed'])
        self.assertEqual(scan['scan_mode'],'cached_read')
        for strict in (True,False):
            view=cup_ops.verify_images(scan,'paas-1',['example:latest'],strict=strict)
            self.assertFalse(view['all_up_to_date'])
            self.assertFalse(view['refresh_confirmed'])
        with patch('cup_ops.core.run',return_value={'exit_code':0,'projection_complete':True,'projection_records':expected}):
            with self.assertRaises(RuntimeError):cup_ops.list_updates()

    def test_large_fixed_probe_and_actual_projection(self):
        images=[{'reference':f'example/image-{i}:latest','server':None,'in_use':True,'result':{'has_update':False}} for i in range(1201)]
        images[0]['result']={'has_update':True,'info':{'type':'version','new_version':'2'}}
        raw=json.dumps({'last_updated':datetime.now(timezone.utc).isoformat(),'images':images}).encode()
        class Response(io.BytesIO): status=200
        class Opener:
            def open(self,url,timeout):
                self.assert_url=url
                return Response(raw)
        opener=Opener();stream=io.StringIO()
        with patch('subprocess.check_output',side_effect=['ghcr.io/sergi0g/cup:v3.6.0','true',json.dumps({'cup-fixture-net':{'IPAddress':'172.18.0.5'}})]),patch('urllib.request.build_opener',return_value=opener),patch.object(sys,'argv',['-c','0','cup-fixture','cup-fixture-net']),redirect_stdout(stream):
            exec(compile(cup_ops.CACHED_PROBE,'cup-fixture','exec'),{})
        self.assertTrue(opener.assert_url.endswith('/json'))
        encoded=stream.getvalue();self.assertGreater(len(encoded),65536)
        # Real local subprocess transport, no SSH or network, exact production decoder.
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'fixture.txt';path.write_text(encoded)
            with patch.object(cup_ops.core,'DATA',Path(d)/'data'),patch.object(cup_ops.core,'ssh_command',return_value=[sys.executable,'-c','import sys;sys.stdout.buffer.write(open(sys.argv[1],"rb").read())',str(path)]):
                scan=cup_ops.read_cached_updates()
        self.assertEqual(scan['monitored'],1201)
        self.assertEqual(scan['updates_available'],1)
        self.assertFalse(scan['refresh_confirmed'])
        self.assertEqual(scan['monitored_images'][-1]['image'],'example/image-1200:latest')

    def test_frame_integrity(self):
        row={'image':'example:latest','cup_server':None,'in_use':True,'status':'update_available'}
        frames=self.records([row])
        for bad in (frames[:-1],frames[:1]+frames[2:],frames[:1]+[['image',1,row]]+frames[2:],frames[:2]+[['update',0,{**frames[2][2],'image':'other:latest'}]]+frames[3:]):
            with self.assertRaises(RuntimeError): cup_ops.assemble(bad,True)

    def test_verify_exact_host_and_image(self):
        rows=[{'host':'paas-1','image':'a:latest','in_use':True,'status':'up_to_date'},
              {'host':'node-b','image':'a:latest','in_use':True,'status':'update_available'},
              {'host':'paas-1','image':'b:latest','in_use':True,'status':'error'},
              {'host':'paas-1','image':'c:latest','in_use':False,'status':'up_to_date'}]
        scan={'monitored_images':rows,'last_updated':'2026-11-25T16:00:00Z'}
        self.assertTrue(cup_ops.verify_images(scan,'paas-1',['a:latest'])['all_up_to_date'])
        result=cup_ops.verify_images(scan,'paas-1',['a:latest','b:latest','c:latest','d:latest'])
        self.assertFalse(result['all_up_to_date'])
        self.assertEqual([r['status'] for r in result['images']],['up_to_date','unknown_or_error','not_in_use','not_monitored'])
        self.assertEqual(cup_ops.verify_images(scan,'node-b',['a:latest'])['images'][0]['status'],'update_available')
    def test_failed_or_ambiguous_response(self):
        for response in ({'exit_code':1,'output':''},{'exit_code':0,'truncated':True,'output':''},{'exit_code':0,'output':'CUP_JSON:{}\nCUP_JSON:{}'},{'exit_code':0,'output':'CUP_JSON:{"updates":[],"updates_available":1}'}):
            with self.subTest(response=response),patch('cup_ops.core.run',return_value=response):
                with self.assertRaises(RuntimeError):cup_ops.list_updates()
    def test_health_template_uses_optional_map_key(self):
        self.assertIn('with index .State "Health"',coolify_ops.INSPECT)
        self.assertNotIn('.State.Health',coolify_ops.INSPECT)

class CupConfigTests(unittest.TestCase):
    def test_unconfigured_cup_refuses_before_any_ssh(self):
        with patch.object(cup_ops,'CONTAINER',None),patch('cup_ops.core.run') as run:
            with self.assertRaisesRegex(RuntimeError,'not configured'):cup_ops.list_updates()
        run.assert_not_called()

    def test_probe_rejects_unsafe_names(self):
        for argv in (['-c','0','-v','n'],['-c','0','cup','a b']):
            with patch.object(sys,'argv',argv),patch('subprocess.check_output') as call:
                with self.assertRaises(ValueError):exec(compile(cup_ops.PROBE,'cup-probe','exec'),{})
            call.assert_not_called()

if __name__=='__main__':
    unittest.main()
