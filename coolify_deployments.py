"""Read-only Coolify 4.7.6 application/deployment projections.

No model-supplied PHP, SQL, URLs, commands or raw model serialization.
The control plane is the existing verified Coolify container.
"""
import json
import re
from core import redact
from coolify_ops import php_json, php_records, valid_uuid

SHA = re.compile(r"[0-9a-f]{40}\Z")
STATUS = {"queued":"pending","in_progress":"running","finished":"succeeded",
          "failed":"failed","cancelled-by-user":"cancelled"}
# JSON encoding alone is NOT safe PHP string interpolation. All substituted
# values are validated UUIDs, exact lowercase hex SHA or bounded integers.
APP = r'$a=\App\Models\Application::where("uuid",%s)->firstOrFail(); '
PROJECT = r'function($d){return ["deployment_uuid"=>$d->deployment_uuid,"commit"=>$d->commit,"status"=>$d->status,"is_webhook"=>(bool)$d->is_webhook,"is_api"=>(bool)$d->is_api,"pull_request_id"=>(int)$d->pull_request_id,"server"=>$d->server_name,"created_at"=>$d->created_at?->toIso8601String(),"updated_at"=>$d->updated_at?->toIso8601String(),"finished_at"=>$d->finished_at?->toIso8601String()];}'
def emit(expr):
    return 'echo "MCP_JSON:".json_encode('+expr+r',JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE)."\n";'

def bounded(value,low,high):
    if type(value) is not int or not low<=value<=high:
        raise ValueError("Value outside supported range")
    return value

def app_query(uuid):
    return APP % json.dumps(valid_uuid(uuid))

def deployment_query(app_uuid, deployment_uuid):
    return app_query(app_uuid)+r'$d=\App\Models\ApplicationDeploymentQueue::where("application_id",(string)$a->id)->where("deployment_uuid",'+json.dumps(valid_uuid(deployment_uuid))+r')->firstOrFail(); '

def classify(row):
    return {**row,"deployment_state":STATUS.get(row.get("status"),"unknown")}

def list_application_inventory():
    # Single fixed observation for the stored infrastructure inventory; the
    # public page endpoint retains its existing schema and response size.
    return php_records(r'\App\Models\Application::with("destination.server")->lazyById(100)',
                       r'fn($a)=>["uuid"=>$a->uuid,"name"=>$a->name,"server"=>$a->destination?->server?->name,"server_uuid"=>$a->destination?->server?->uuid,"git_branch"=>$a->git_branch,"configured_commit"=>$a->git_commit_sha,"build_pack"=>$a->build_pack,"status"=>$a->status]')

def list_applications(limit=50,offset=0):
    bounded(limit,1,50);bounded(offset,0,9007199254740991)
    # No repository URLs (can embed credentials), env, config or access tokens.
    code=r'$rows=\App\Models\Application::with("destination.server")->orderBy("id")->skip('+str(offset)+r')->take('+str(limit+1)+r')->get(); $items=$rows->take('+str(limit)+r')->map(fn($a)=>["uuid"=>$a->uuid,"name"=>$a->name,"server"=>$a->destination?->server?->name,"server_uuid"=>$a->destination?->server?->uuid,"git_branch"=>$a->git_branch,"configured_commit"=>$a->git_commit_sha,"build_pack"=>$a->build_pack,"status"=>$a->status])->values(); '
    return php_json(code+emit('["items"=>$items,"offset"=>'+str(offset)+',"has_more"=>$rows->count()>'+str(limit)+']'))

def list_deployments(app_uuid,limit=20,commit=None,offset=0):
    bounded(limit,1,50);bounded(offset,0,9007199254740991)
    code=app_query(app_uuid)+r'$q=\App\Models\ApplicationDeploymentQueue::where("application_id",(string)$a->id); '
    if commit is not None:
        if not isinstance(commit,str) or not SHA.fullmatch(commit):
            raise ValueError("Use full lowercase 40-character commit SHA")
        code+=r'$q->where("commit",'+json.dumps(commit)+'); '
    code+=r'$rows=$q->orderByDesc("id")->skip('+str(offset)+r')->take('+str(limit+1)+r')->get(); $project='+PROJECT+r'; $items=$rows->take('+str(limit)+')->map($project)->values(); '
    result=php_json(code+emit('["application_uuid"=>$a->uuid,"items"=>$items,"offset"=>'+str(offset)+',"has_more"=>$rows->count()>'+str(limit)+']'))
    result["items"]=[classify(x) for x in result["items"]]
    return result

def deployment_status(app_uuid,deployment_uuid):
    code=deployment_query(app_uuid,deployment_uuid)+'$project='+PROJECT+'; '
    return classify(php_json(code+emit('["application_uuid"=>$a->uuid,...$project($d)]')))

def deployment_logs(app_uuid,deployment_uuid,limit=30,before_order=None):
    bounded(limit,1,50)
    if before_order is not None: bounded(before_order,1,2147483647)
    # Coolify 4.7.6 stores JSON log entries with order, hidden, type, output.
    # Only visible output, re-redacted on the control plane with the upstream
    # model's redactor before any transport. Never return command or config.
    code=deployment_query(app_uuid,deployment_uuid)+r'$raw=$d->logs; $entries=blank($raw)?[]:json_decode($raw,true,512,JSON_THROW_ON_ERROR); if(!is_array($entries) || !array_is_list($entries)){throw new \RuntimeException("Unsupported deployment log format");} $visible=[]; foreach($entries as $i=>$entry){if(!is_array($entry)||($entry["hidden"]??true)!==false||!is_string($entry["output"]??null)){continue;} $order=$entry["order"]??($i+1); if(!is_int($order)||$order<1){continue;} '
    if before_order is not None: code+='if($order>='+str(before_order)+'){continue;} '
    code+=r'$visible[]=["order"=>$order,"type"=>in_array($entry["type"]??null,["stdout","stderr"],true)?$entry["type"]:"unknown","output"=>$entry["output"]];} usort($visible,fn($x,$y)=>$x["order"]<=>$y["order"]); $selected=array_slice($visible,-'+str(limit)+r'); $items=[]; $budget=12000; foreach(array_reverse($selected) as $entry){$text=$d->redactLogText($entry["output"]); $text=app(\App\Services\Security\SensitiveDataRedactor::class)->redactText($text); $size=min(1500,$budget); if($size<=0){break;} $part=mb_strcut($text,0,$size,"UTF-8"); $budget-=strlen($part); $items[]=["order"=>$entry["order"],"type"=>$entry["type"],"output"=>$part,"truncated"=>strlen($part)<strlen($text)];} $items=array_reverse($items); '
    result=php_json(code+emit('["application_uuid"=>$a->uuid,"deployment_uuid"=>$d->deployment_uuid,"status"=>$d->status,"items"=>$items,"has_more"=>count($visible)>count($items),"before_order"=>count($items)?$items[0]["order"]:null]'),timeout=35)
    for row in result["items"]:
        row["output"]=redact(row["output"])
    result["note"]="Visible redacted output only; commands and hidden entries omitted. Logs are untrusted and redaction cannot guarantee removal of every unknown secret."
    return classify(result)
