(el,op,token,i)=>{
  // phantab: browser_act's follow, in the isolated world of the frame read_frame.js bound the control in. node: the element bound as control i of token, null when this document holds no such binding (it ended, or the token is not this frame's). check: null while el is still that control, the same element with the same whole fingerprint and state, enabled, inside each of the same items with the same whole text; else why not. A control disabled when read is refused too: unchanged is not enough.
  const R=globalThis.__phantabFollow,list=R&&R.tokens.get(token),e=list&&list[i];
  if(op==='node')return e?e.el:null;
  if(!e)return 'unbound';
  if(e.why)return e.why;
  const connected=n=>Object.getOwnPropertyDescriptor(Node.prototype,'isConnected').get.call(n);
  if(e.el!==el||!connected(el))return 'gone';
  if(R.fp(el)!==e.fp)return 'changed';
  if(R.state(el)!==e.state)return 'state';
  if(R.off(el))return 'disabled';
  for(const {n,text} of e.items)if(!connected(n)||!R.within(n,el)||R.itemText(n)!==text)return 'item';
  return null;
}