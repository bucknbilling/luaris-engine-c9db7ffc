local function reject() error("LUARIS_DELIVERY_AUTH",0) end
local function hex(value,length)
    if type(value)~="string" or #value~=length*2 or value:find("[^0-9a-f]") then reject() end
    local out=buffer.create(length)
    for i=0,length-1 do buffer.writeu8(out,i,tonumber(value:sub(i*2+1,i*2+2),16)) end
    return out
end
local alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local symbols={} for i=1,64 do symbols[string.byte(alphabet,i)]=i-1 end
local function base64(value)
    local length=#value
    if length%4~=0 or length>180*1024*1024 then reject() end
    local padding=value:sub(-2)=="==" and 2 or (value:sub(-1)=="=" and 1 or 0)
    local size=length/4*3-padding
    local out=buffer.create(size)
    local offset=0
    for i=1,length,4 do
        local a,b=symbols[string.byte(value,i)],symbols[string.byte(value,i+1)]
        local c,d=symbols[string.byte(value,i+2)],symbols[string.byte(value,i+3)]
        if a==nil or b==nil then reject() end
        if c==nil and not (i==length-3 and padding==2) then reject() end
        if d==nil and not (i==length-3 and padding>=1) then reject() end
        if i==length-3 and ((padding==2 and b%16~=0) or (padding==1 and (c==nil or c%4~=0))) then reject() end
        local word=a*262144+b*4096+(c or 0)*64+(d or 0)
        if offset<size then buffer.writeu8(out,offset,math.floor(word/65536)) end
        if offset+1<size then buffer.writeu8(out,offset+1,math.floor(word/256)%256) end
        if offset+2<size then buffer.writeu8(out,offset+2,word%256) end
        offset=offset+3
    end
    return out
end
return function(body,key,public,context)
    if type(body)~="string" or #body>180*1024*1024 or type(context)~="string" then reject() end
    local nonce,tag,signature,encoded=body:match("^LUARIS1:([0-9a-f]+):([0-9a-f]+):([0-9a-f]+):([A-Za-z0-9+/=]*)$")
    if not nonce then reject() end
    local n,t,s=hex(nonce,12),hex(tag,16),hex(signature,64)
    local ciphertext=base64(encoded)
    local aad="Luaris delivery v1\000"..context
    local sealed=buffer.tostring(ciphertext)..buffer.tostring(t)
    local message=buffer.fromstring(aad..buffer.tostring(n)..sealed)
    if not verify(message,hex(public,32),s) then reject() end
    return decrypt(sealed,buffer.tostring(n),key,0,nil,aad)
end
