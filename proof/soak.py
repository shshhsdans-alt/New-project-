"""Run from the release checkout with PYTHONPATH=tests:src and a disposable migrated PostgreSQL database."""
import asyncio
import math
import os
import time
from collections import Counter

import psycopg
from adae_testkit import (
    RECEIPT_SIGNER,
    KeySigner,
    ack_all,
    add_trust_anchor,
    new_tenant,
    register_consumer,
    revoke,
)
from test_request_path_postgres import CONSUMER, Env

from ada_ledger.delegation import delegation_digest
from ada_ledger.postgres import LedgerRejected, PostgresLedger
from ada_ledger.request_path import RequestDenied


async def run():
    dsn=os.environ['ADA_TEST_DATABASE_URL']
    fds=lambda:len(os.listdir('/proc/self/fd'))
    before=fds()
    admin=PostgresLedger(dsn,receipt_signer=RECEIPT_SIGNER)
    runtime=PostgresLedger(psycopg.conninfo.make_conninfo(dsn,options='-c role=service_role'),receipt_signer=RECEIPT_SIGNER,max_size=12)
    await admin.open()
    await runtime.open()
    groups=[]
    latency=[]
    counts=Counter()
    cut=False
    async def submit(i,epoch):
        group=i%2
        env,chain=groups[group]
        after=cut
        start=time.perf_counter()
        try:
            await env.accept(chain,amount=1,currency='USD',epoch=epoch)
        except (LedgerRejected, RequestDenied) as exc:
            if exc.reason != ('spend_ceiling_exceeded' if group else 'revoked'):
                raise
            counts[exc.reason]+=1
        else:
            assert group or not after, 'accepted after ancestor revocation'
            counts[('active','limited')[group]]+=1
        latency.append((time.perf_counter()-start)*1000)
    try:
        for limit in [6000,20]:
            tenant=new_tenant(dsn)
            root=KeySigner('root-key')
            add_trust_anchor(dsn,tenant,key_type='root_authority',subject='org:acme',jwk=root.public_jwk())
            signer=await register_consumer(admin,tenant,CONSUMER)
            env=Env(runtime,tenant,root,signer)
            chain,_=env.chain(ceilings=[(6000,limit)]*3)
            groups.append((env,chain))
        start=time.monotonic()
        for batch in range(1200):
            await asyncio.sleep(max(0,start+batch/10-time.monotonic()))
            if batch==600:
                env,chain=groups[0]
                await revoke(admin,env.tenant,delegation_digest(chain[0]))
                await ack_all(admin,env.tenant,CONSUMER,env.ack)
                cut=True
            epochs=await asyncio.gather(*(runtime.get_revocation_epoch(tenant_id=env.tenant) for env,_ in groups))
            await asyncio.gather(*(submit(i,epochs[i%2]) for i in range(batch*5,batch*5+5)))
        await asyncio.sleep(max(0,start+120-time.monotonic()))
        elapsed=time.monotonic()-start
        assert counts=={'active': 1500, 'limited': 20, 'revoked': 1500, 'spend_ceiling_exceeded': 2980},counts
        with psycopg.connect(dsn) as db:
            for (env,chain),accepted in zip(groups,[1500,20],strict=True):
                assert db.execute('select count(*) from public.ada_accepted_actions where tenant_id=%s',(env.tenant,)).fetchone()==(accepted,)
                assert db.execute('select calls,spend_minor from public.ada_delegation_usage where tenant_id=%s',(env.tenant,)).fetchall()==[(accepted,accepted)]*len(chain)
            version=db.execute('show server_version').fetchone()[0]
    finally:
        await runtime.close()
        await admin.close()
    delta=fds()-before
    assert delta==0,delta
    latency.sort()
    return {
        "revision": os.environ["ADAE_SHA"],
        "role": "service_role",
        "postgres": version,
        "requests": len(latency),
        "duration_s": elapsed,
        "rate": len(latency) / elapsed,
        "counts": counts,
        "client_fd_delta": delta,
        "latency_ms": {
            f"p{p}": latency[math.ceil(len(latency) * p / 100) - 1]
            for p in [50, 95, 99]
        },
        "scope": "signed v4 acceptance; synthetic workload identity; no mTLS or CA rollover",
    }

