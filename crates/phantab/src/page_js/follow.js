(el,op,token,i)=>{
  // phantab: browser_act's follow, in the isolated world of the frame read_frame.js bound the control in. node: the element bound as control i of token, null when this document holds no such binding (it ended, or the token is not this frame's). check: null while el is still that control, the same element with the same whole fingerprint and state, inside the same item with the same whole text; else why not.
  const R=globalThis.__phantabFollow,list=R&&R.tokens.get(token),e=list&&list[i];
  if(op==='node')return e?e.el:null;
  if(!e)return 'unbound';
  if(e.why)return e.why;
  const connected=n=>Object.getOwnPropertyDescriptor(Node.prototype,'isConnected').get.call(n);
  if(e.el!==el||!connected(el))return 'gone';
  if(R.fp(el)!==e.fp)return 'changed';
  if(R.state(el)!==e.state)return 'state';
  if(!connected(e.item)||!R.within(e.item,el)||R.itemText(e.item)!==e.text)return 'item';
  return null;
}