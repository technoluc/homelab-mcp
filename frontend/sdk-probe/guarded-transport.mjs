// Use the official SDK Protocol and JSONRPCMessageSchema, but check the raw
// discriminator before the SDK's legacy codec can strip it. No payload logs.
// This adapter only carries messages; App owns IDs, callbacks, timeouts and
// negotiation. Never synthesize a successful response or replay a request.
export function guardedTransport(schema, self=window, peer=self.parent) {
  const object=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
  const incomplete=x=>object(x)&&Object.hasOwn(x,'resultType')&&x.resultType!=='complete';
  let started=false,closed=false;
  const bad=()=>transport.onerror?.(Error('Invalid or incomplete SDK bridge message'));
  function receive(event) {
    if(!started||closed||event.source!==peer)return;
    let raw=event.data;
    if(!object(raw)||raw.jsonrpc!=='2.0')return;
    if(raw.method==='ui/notifications/tool-result'&&incomplete(raw.params)) {bad();return;}
    if(Object.hasOwn(raw,'result')&&incomplete(raw.result)) {
      // A local rejection for this exact response ID, not a server status.
      // The SDK settles its existing promise; the controller reconciles read-only.
      raw={jsonrpc:'2.0',id:raw.id,error:{code:-32603,message:'Incomplete SDK result; no replay'}};
    }
    const parsed=schema.safeParse(raw);
    if(!parsed.success){bad();return;}
    transport.onmessage?.(parsed.data);
  }
  const transport={
    async start(){if(started||closed||peer===self)throw Error('SDK bridge unavailable');started=true;self.addEventListener('message',receive);},
    async send(message){if(!started||closed)throw Error('SDK bridge closed');peer.postMessage(message,'*');},
    async close(){if(closed)return;closed=true;self.removeEventListener('message',receive);transport.onclose?.();}
  };
  return transport;
}
