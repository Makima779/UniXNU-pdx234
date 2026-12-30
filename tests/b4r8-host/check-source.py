from pathlib import Path as P
import tempfile,subprocess,shutil,re,ast
w=P('${PDX_REPO_ROOT}')
def names(d):return set(re.findall('^--- a/(.*)$',P(d).read_text(),re.M))
a='B4r7-to-r8.diff';b='B3-to-B4r8.diff';o='B3-to-B4r7.diff';pre='B4r7-pre-r8.diff'
with tempfile.TemporaryDirectory() as tmp:
 root=P(tmp)
 def apply(f,rev=False):
  subprocess.run(['git','apply',*(['--reverse'] if rev else []),str(P(f).absolute())],check=True,cwd=root)
 for n in names(b)|names(pre):
  f=root/n;f.parent.mkdir(exist_ok=True,parents=True)
  shutil.copyfile(w/n,f)
 apply(a,True)
 old={n:(root/n).read_bytes() for n in names(pre)|names(b)}
 apply(pre,True)
 for n in names(pre)|names(b):assert (root/n).read_bytes()==subprocess.check_output(['git','show','HEAD:'+n],cwd=w),n
 apply(pre);apply(o,True)
 for n in names(o):assert (root/n).read_bytes()==(P('before')/n).read_bytes(),n
 apply(b)
 for n in names(b)|names(pre):assert (root/n).read_bytes()==(w/n).read_bytes(),n
 print('PASS HEAD -> r7 backup -> reverse historical B3 diff -> B3-to-r8 == final tree, byte-for-byte')
 print('PASS files HEAD/r7',len(names(pre)),'r7/r8',len(names(a)),'B3/r8',len(names(b)))
 for n in ('trace-lpa.py','live.py','verify.py'):
  src=P(n).read_text()
  if n=='verify.py':assert 'a126 en=1 st=7 err=0/0' in src;continue
  prefixes=[ast.literal_eval(t.args[0]) for t in ast.walk(ast.parse(src)) if isinstance(t,ast.Call) and isinstance(t.func,ast.Attribute) and t.func.attr=='startswith' and isinstance(t.args[0],ast.Tuple) and 'a126 en' in ast.unparse(t)]
  assert any('probe=' in z for z in prefixes)
 dump='kernel/pdxpower/PdxGa5Dump.inc'
 for k in ('probe=','a126 en'):
  def fmt(t):return next(x.split('"')[1].split('\\n')[0] for x in t.splitlines() if 'GL5("'+k in x)
  assert fmt((w/dump).read_text()).startswith(fmt(old[dump].decode()))
 print('PASS GA5 previous format prefixes and trace-lpa/live/verify selectors (source only, no device scripts executed)')
