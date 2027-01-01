from __future__ import annotations
import json,os,re,sys,time
from pathlib import Path
from agathodaimon import _envelope
from agathodaimon.storage.backup._nas_sync_guard import (
    BLKID, DENYLIST, DESTINATION, FINDMNT, JOURNALCTL, KERNEL_ERROR, LSBLK, KernelRefusal, Refusal,
    acquire_lock, bounded, checked, command, device_facts, kernel_gate, lock_file, measure,
    mount_info, names_device, parse_rsync_stats, partlabel, run, shrink_reasons, tokens,
)
from agathodaimon.storage.nas import deed
from agathodaimon._nidus.receipt_fields import nullable_signal

RSYNC="/usr/bin/rsync"
SOURCE=Path("/mnt/nas"); MAX_INPUT=65536

def receipt(action,outcome,planned=False,mutation=False,**fields):
 defaults={"reason":None,"checks":[],"rsyncExitCode":None,"rsyncStats":None,"maxDelete":None,"maxDeleteBasis":None,"coldStart":None}
 return {"action":action,"ok":outcome=="ok","outcome":outcome,"planned":planned,"mutation_performed":mutation,"first_missing_signal":nullable_signal("none" if outcome=="ok" else fields.get("reason",outcome)),**defaults,**fields}
def finish(v): return v
def refused(action,reason,checks=None,**fields): return finish(receipt(action,"refused",reason=reason,checks=checks or [],**fields))
def sync(baseline=None,accept_shrink=False,planned=False,runner=command,measure_fn=None):
 action="sync"; checks=[]; facts={"sourcePath":str(SOURCE),"destinationPath":str(DESTINATION),"coldStart":baseline is None,"rsyncExitCode":None,"rsyncStats":None,"maxDelete":None,"maxDeleteBasis":None}; fd=None; attempted=False
 try:
  if measure_fn is None: measure_fn=measure
  fd=acquire_lock(); checked(checks,"single-instance-lock",mode="nonblocking")
  s,st=mount_info(SOURCE,runner); checked(checks,"source-mountpoint",source=s,target=st)
  d,dt=mount_info(DESTINATION,runner); checked(checks,"destination-mountpoint",source=d,target=dt)
  sf,df=device_facts(s,runner),device_facts(d,runner); facts.update(sourceDevice=s,destinationDevice=d)
  if sf["roots"]&df["roots"]: raise Refusal("source-and-destination-share-backing-device")
  checked(checks,"different-backing-devices",sourceRoots=sorted(sf["roots"]),destinationRoots=sorted(df["roots"]))
  label=partlabel(df,runner); facts["backupPartlabel"]=label
  if label in DENYLIST: raise Refusal("backup-partlabel-denied:"+label)
  checked(checks,"backup-partlabel-allowed",partlabel=label); scopes=kernel_gate(sf,df,runner); checked(checks,"current-boot-kernel-log-clean",attachScopes=scopes)
  files,bytes_=measure_fn(SOURCE); old=baseline; facts.update(currentFileCount=files,currentTotalBytes=bytes_,priorState=old); checked(checks,"source-measured",fileCount=files,totalBytes=bytes_)
  if old is None:
   facts.update(coldStart=True,notice="COLD START: no last-good state; current file count sets the deletion cap")
   if accept_shrink:
    facts.update(shrinkOverride="metadata.acceptShrink",overrideNotice="CRITICAL OVERRIDE: metadata.acceptShrink was supplied on cold start; no shrink baseline existed and every safety check remained enforced")
    print(facts["overrideNotice"],file=sys.stderr,flush=True)
  else:
   reasons=shrink_reasons(files,bytes_,old)
   if reasons and not accept_shrink: raise Refusal("source-shrink-refused:"+",".join(reasons))
   checked(checks,"shrink-canary",exceeded=bool(reasons),bypassed=bool(reasons and accept_shrink))
   if accept_shrink:
    facts.update(shrinkOverride="metadata.acceptShrink",overrideNotice="CRITICAL OVERRIDE: metadata.acceptShrink was supplied; only the shrink gate may be bypassed, and every other safety check remained enforced")
    print(facts["overrideNotice"],file=sys.stderr,flush=True)
  reference=files if old is None else old["fileCount"]; cap=max(1000,(reference*20)//100); basis="cold-start-current-file-count" if old is None else "last-good-file-count"
  argv=[RSYNC,"-aH","--stats","--delete-delay","--exclude=lost+found",
        "--exclude=/.Trash-*","--exclude=/$RECYCLE.BIN","--exclude=.DS_Store",
        "--max-delete="+str(cap),str(SOURCE)+"/",str(DESTINATION)+"/"]; facts.update(rsyncArgv=argv,maxDelete=cap,maxDeleteBasis=basis)
  if planned: return finish(receipt(action,"ok",planned=True,checks=checks,reason=None,**facts))
  attempted=True; r=run(argv,runner); facts.update(rsyncExitCode=r.returncode,rsyncStats=parse_rsync_stats(r.stdout))
  if r.returncode==25: return finish(receipt(action,"failed",mutation=True,reason="CRITICAL: rsync deletion cap "+str(cap)+" was exceeded",checks=checks,exitCode=25,**facts))
  if r.returncode: return finish(receipt(action,"failed",mutation=True,reason="rsync-failed:exit-"+str(r.returncode),checks=checks,exitCode=r.returncode,**facts))
  final_files,final_bytes=measure_fn(SOURCE); checked(checks,"source-remeasured-after-sync",fileCount=final_files,totalBytes=final_bytes)
  facts.update(finalFileCount=final_files,finalTotalBytes=final_bytes)
  return finish(receipt(action,"ok",mutation=True,checks=checks,reason=None,exitCode=0,**facts))
 except Refusal as e:
  if isinstance(e,KernelRefusal): checks.append({"name":"current-boot-kernel-log-clean","ok":False,"attachScopes":e.attach_scopes})
  if attempted:
   not_launched=str(e)=="required-tool-missing:"+RSYNC or str(e).startswith("command-unavailable:"+RSYNC+":")
   return finish(receipt(action,"failed",mutation=not not_launched,reason=str(e),checks=checks,**facts))
  return refused(action,str(e),checks=checks,**facts)
 except Exception as e: return finish(receipt(action,"failed",mutation=attempted,reason="unexpected-sync-failure:"+bounded(e),checks=checks,exitCode=1,**facts))
 finally:
  if fd is not None: os.close(fd)

def dispatch(x):
 if not isinstance(x,dict): raise Refusal("agathodaimon-nas-request-invalid")
 body=x.get("payload")
 actuator=x["actuator"] if "actuator" in x else body.get("actuator") if isinstance(body,dict) else None
 if actuator!="nas-sync": raise Refusal("agathodaimon-nas-request-invalid")
 metadata=x["metadata"] if "metadata" in x else body.get("metadata") if isinstance(body,dict) else None
 if not isinstance(metadata,dict): raise Refusal("agathodaimon-nas-request-invalid")
 p=metadata; action=p.get("action"); planned=p.get("dry-run",False); override=p.get("acceptShrink",False); baseline=p.get("baseline")
 if action!="sync": raise Refusal("agathodaimon-nas-action-invalid")
 if type(planned) is not bool or type(override) is not bool: raise Refusal("agathodaimon-nas-planned-invalid")
 if baseline is not None:
  if not isinstance(baseline,dict) or any(type(baseline.get(k)) is not int or baseline[k]<0 for k in ("fileCount","totalBytes")): raise Refusal("agathodaimon-nas-baseline-invalid")
  baseline={k:baseline[k] for k in ("fileCount","totalBytes")}
 return sync(baseline,override,planned)
def read_envelope():
 try:
  return _envelope.read(max_input_bytes=MAX_INPUT)
 except _envelope.EnvelopeError as e:
  if str(e)=="agathodaimon-envelope-input-too-large":
   raise Refusal("agathodaimon-nas-request-too-large") from e
  cause=e.__cause__
  if isinstance(cause,OSError): raise cause
  if isinstance(cause,json.JSONDecodeError) and cause.doc=="":
   raise Refusal("agathodaimon-nas-request-empty") from e
  raise Refusal("agathodaimon-nas-request-invalid") from e
 except (ValueError,RecursionError) as e:
  raise Refusal("agathodaimon-nas-request-invalid") from e
def record_deed(v,started):
 reason=nullable_signal(v.get("first_missing_signal"))
 signal=reason.split(":",1)[0] if isinstance(reason,str) else None if v.get("ok") is True else "nas-operation-failed"
 safe_receipt={"ok":v.get("ok") is True,"outcome":v.get("outcome"),"first_missing_signal":nullable_signal(signal)}
 stats=v.get("rsyncStats")
 raw=stats.get("Total transferred file size") if isinstance(stats,dict) else None
 match=re.fullmatch(r"([0-9][0-9,]*) bytes",raw) if isinstance(raw,str) else None
 try: transferred=int(match.group(1).replace(",","")) if match else None
 except ValueError: transferred=None
 counts={}
 for key,name in (("Number of regular files transferred","files_transferred"),("Number of deleted files","files_deleted")):
  raw=stats.get(key) if isinstance(stats,dict) else None
  if isinstance(raw,str) and re.fullmatch(r"[0-9]+(?:,[0-9]{3})*",raw):
   try: counts[name]=int(raw.replace(",",""))
   except ValueError: pass
 final=v.get("finalFileCount")
 if type(final) is int and final>=0: counts["file_count"]=final
 try: deed.record("nas-sync-mirror","nas-sync",safe_receipt,started,transferred_bytes=transferred,counts=counts)
 except Exception:
  v["deedLogSignal"]="agathodaimon-nas-deed-log-unavailable"
  if v.get("ok") is True:
   v["ok"]=False; v["outcome"]="failed"; v["first_missing_signal"]=nullable_signal(v["deedLogSignal"])

def main(argv=None):
 extra_words=len(sys.argv)>1 if argv is None else bool(list(argv))
 request=None; started=time.monotonic()
 try:
  # Reject extra invocation words; argv never supplies any request data.
  if extra_words: raise Refusal("agathodaimon-nas-cli-arguments-invalid")
  request=read_envelope(); v=dispatch(request.value)
 except Refusal as e: v=refused("sync",str(e))
 except Exception as e: v=finish(receipt("sync","failed",reason="agathodaimon-nas-unexpected:"+bounded(e)))
 if request is not None:
  body=request.value.get("payload")
  metadata=request.value.get("metadata")
  if metadata is None and isinstance(body,dict): metadata=body.get("metadata")
  if isinstance(metadata,dict) and metadata.get("action")=="sync" and metadata.get("dry-run") is not True:
   record_deed(v,started)
  v=_envelope.attach(v,request)
 print(json.dumps(v,sort_keys=True)); return 0 if v["outcome"]=="ok" else int(v.get("exitCode",1)) or 1
if __name__=="__main__": raise SystemExit(main())
