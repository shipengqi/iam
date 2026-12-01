"""Run C1 and original-generation regression twice on both SQL engines."""
import os,subprocess,sys
from pathlib import Path
from urllib.parse import urlsplit,urlunsplit
os.umask(0o077)
evidence=Path(sys.argv[1]);evidence.mkdir(parents=True,exist_ok=True)
for driver in ('postgres','mysql'):
 env=os.environ.copy()
 if driver=='postgres':
  uri=urlsplit(env['DB_DSN']);dsn=urlunsplit((uri.scheme,uri.netloc,'/iam_c1_migration',uri.query,''))
 else:
  dsn='root:'+env['MYSQL_ROOT_PASSWORD']+'@tcp(127.0.0.1:3306)/iam_c1_migration?parseTime=true&loc=UTC'
 env.update(B1_DB_DRIVER=driver,B1_DB_DSN=dsn,B1_REDIS_ADDR=env['REDIS_ADDR'])
 for run in ('first','second'):
  path=evidence/(driver+'-'+run+'.log')
  with path.open('wb') as log:
   result=subprocess.run(['go','test','github.com/iam-platform/iam/apps/auth-service/internal/handler','github.com/iam-platform/iam/apps/auth-service/internal/oidc','-run','^Test(C1(RegisteredClientPolicySQL|IndependentZitadelRP|PKCEAndExactRedirectMatrix|ClientAuthenticationAndCurrentPolicy|TokenPurposeAudienceAndProfileScope|RefreshPreservesOriginalGrantAndChecksCurrentPolicy|DiscoveryHasStandardTopLevelFields|TokenErrorsAreOAuthObjects|PKCERejectsMalformedVerifiers)|B1OriginalGenerationCannotBeUpgraded)$','-v','-count=1'],env=env,stdout=log,stderr=subprocess.STDOUT)
  text=path.read_text()
  if result.returncode or '--- SKIP:' in text or '--- PASS: TestB1OriginalGeneration' not in text or '--- PASS: TestC1RegisteredClientPolicySQL' not in text:
   raise SystemExit('C1 '+driver+' matrix failed: '+str(path))
  print(driver+' '+run+' C1 and original-generation matrix passed without skips')
