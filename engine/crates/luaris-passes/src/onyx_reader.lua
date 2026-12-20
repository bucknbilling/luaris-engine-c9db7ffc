  local nonce=generations[pc]
  local encoded_op,encoded_arg,tag1,tag2=ins[1],ins[2],ins[4],ins[5]
  if not nonce or not encoded_op or not encoded_arg or ins[3]~=nil then __onyx_fail("ONYX_CODE") end
  local wire=encoded_op-nonce*c1
  -- Both tags cover the resident opcode; decode its current bank only for dispatch.
  local cycle=nonce%512
  local phase=cycle>=256 and 256 or 0
  local op=wire-phase
  local arg=encoded_arg-nonce*c2
  if op<0 or op>255 or tag1~=(offset1[pc]+nonce*70747+wire*269+arg)%16777213 or tag2~=(offset2[pc]+nonce*75067+wire*277+arg)%15485863 then __onyx_fail("ONYX_CODE") end
  $INTENSE_CHECK$
  local advance=1+context%16
  local fresh=nonce+advance
  if fresh>=16777213 then
   fresh=fresh-16777212
   ins[1],ins[2]=op+fresh*c1,arg+fresh*c2
   ins[4],ins[5]=(tag1+(fresh-nonce)*70747-phase*269)%16777213,(tag2+(fresh-nonce)*75067-phase*277)%15485863
  else
   ins[1],ins[2]=encoded_op+advance*c1,encoded_arg+advance*c2
   local t1,t2=tag1+advance*70747,tag2+advance*75067
   if cycle-phase+advance>=256 then
    local shift=256-2*phase
    ins[1]=ins[1]+shift
    t1,t2=t1+shift*269,t2+shift*277
   end
   if t1>=16777213 then t1=t1-16777213 end
   if t2>=15485863 then t2=t2-15485863 end
   ins[4],ins[5]=t1,t2
  end
  generations[pc]=fresh
  $INTENSE_UPDATE$
