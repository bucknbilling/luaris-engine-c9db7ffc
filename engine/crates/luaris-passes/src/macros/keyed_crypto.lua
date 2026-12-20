-- Independent RFC 8439 decoder. No loadstring, native crypto extension, or
-- host bit library is required. Lua numbers keep every intermediate exact.
return (function()
    local floor, char, byte, sub, concat = math.floor, string.char, string.byte, string.sub, table.concat
    local type_, error_, rawget_, next_ = type, error, rawget, next
    local tonumber_, buffer_, load_ = tonumber, buffer, loadstring or load
    local modulus = 4294967296
    local xorNibbles
    local function xor(a,b)
        if not xorNibbles then
            local values={}
            for x=0,15 do for y=0,15 do
                local a,b,value,place=x,y,0,1
                for i=1,4 do
                    if a%2~=b%2 then value=value+place end
                    a=floor(a/2) b=floor(b/2) place=place*2
                end
                values[x*16+y+1]=value
            end end
            xorNibbles=values
        end
        local value,place=0,1
        for i=1,8 do
            value=value+xorNibbles[(a%16)*16+b%16+1]*place
            a=floor(a/16) b=floor(b/16) place=place*16
        end
        return value
    end
    local function band(a,b) return (a+b-xor(a,b))/2 end
    local function xor3(a,b,c) return xor(xor(a,b),c) end
    local function rotate(a,n) return floor(a/2^n)+(a%2^n)*2^(32-n) end
    if type_(bit32)=="table" and type_(bit32.bxor)=="function" and type_(bit32.band)=="function" and type_(bit32.rrotate)=="function" then
        xor=bit32.bxor xor3=bit32.bxor band=bit32.band rotate=bit32.rrotate
    end
    local function failure(kind) error_("LUARIS_ENCRYPT_"..kind,0) end
    local function le32(s,i)
        return byte(s,i)+byte(s,i+1)*256+byte(s,i+2)*65536+byte(s,i+3)*16777216
    end
    local function bytes32(n)
        return char(n%256,floor(n/256)%256,floor(n/65536)%256,floor(n/16777216)%256)
    end
    local function bytes64(n) return bytes32(n%modulus)..bytes32(floor(n/modulus)) end
    local k={1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298}
    local function sha256(message)
        local h={1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225}
        local length=#message
        local pad={message,char(128)}
        for i=1,(55-length)%64 do pad[#pad+1]=char(0) end
        -- Numeric key material is bounded to 64 bytes plus the domain prefix.
        pad[#pad+1]=char(0,0,0,0,floor(length/2097152)%256,floor(length/8192)%256,floor(length/32)%256,(length*8)%256)
        message=concat(pad)
        local w={}
        for start=1,#message,64 do
            for i=1,16 do local p=start+(i-1)*4 w[i]=byte(message,p)*16777216+byte(message,p+1)*65536+byte(message,p+2)*256+byte(message,p+3) end
            for i=17,64 do
                local x,y=w[i-15],w[i-2]
                local a=xor3(rotate(x,7),rotate(x,18),floor(x/8))
                local b=xor3(rotate(y,17),rotate(y,19),floor(y/1024))
                w[i]=(w[i-16]+a+w[i-7]+b)%modulus
            end
            local a,b,c,d,e,f,g,z=h[1],h[2],h[3],h[4],h[5],h[6],h[7],h[8]
            for i=1,64 do
                local s1=xor3(rotate(e,6),rotate(e,11),rotate(e,25))
                local choice=band(e,f)+band(modulus-1-e,g)
                local t1=(z+s1+choice+k[i]+w[i])%modulus
                local s0=xor3(rotate(a,2),rotate(a,13),rotate(a,22))
                local majority=band(a,b)+band(xor(a,b),c)
                z=g g=f f=e e=(d+t1)%modulus d=c c=b b=a a=(t1+s0+majority)%modulus
            end
            h[1]=(h[1]+a)%modulus h[2]=(h[2]+b)%modulus h[3]=(h[3]+c)%modulus h[4]=(h[4]+d)%modulus
            h[5]=(h[5]+e)%modulus h[6]=(h[6]+f)%modulus h[7]=(h[7]+g)%modulus h[8]=(h[8]+z)%modulus
        end
        local out={}
        for i=1,8 do local n=h[i] out[i]=char(floor(n/16777216)%256,floor(n/65536)%256,floor(n/256)%256,n%256) end
        return concat(out)
    end
    local function keybytes(k,mode)
        if mode>0 then
            if mode==1 then k={k} end
            local count=mode==1 and 1 or mode-1
            local data={"Luaris numeric key v3\000"}
            for i=1,count do
                local n=rawget_(k,i)
                if type_(n)~="number" or n%1~=0 or n<=-9007199254740992 or n>=9007199254740992 then failure("KEY") end
                -- Floor division gives exact two's-complement low/high words.
                data[#data+1]=bytes32(n%modulus)..bytes32(floor(n/modulus)%modulus)
            end
            return sha256(concat(data))
        end
        if type_(k)=="string" then
            if #k==66 and sub(k,1,1)=="{" and sub(k,-1)=="}" then k=sub(k,2,-2) end
            if #k~=64 then failure("KEY") end
            local out={}
            for i=1,64,2 do
                local pair=sub(k,i,i+1)
                if not pair:match("^[0-9a-fA-F][0-9a-fA-F]$") then failure("KEY") end
                out[#out+1]=char(tonumber(pair,16))
            end
            return concat(out)
        end
        if type_(k)~="table" then failure("KEY") end
        for index in next_,k do
            if type_(index)~="number" or index%1~=0 or index<1 or index>32 then failure("KEY") end
        end
        local out={}
        for i=1,32 do
            local n=rawget_(k,i)
            if type_(n)~="number" or n%1~=0 or n<0 or n>255 then failure("KEY") end
            out[i]=char(n)
        end
        return concat(out)
    end
    local fast_block
    local function block(key,nonce,counter)
        if fast_block then return fast_block(key,nonce,counter) end
        local s={1634760805,857760878,2036477234,1797285236}
        for i=1,8 do s[i+4]=le32(key,(i-1)*4+1) end
        s[13]=counter
        for i=1,3 do s[i+13]=le32(nonce,(i-1)*4+1) end
        local x={} for i=1,16 do x[i]=s[i] end
        local function quarter(a,b,c,d)
            x[a]=(x[a]+x[b])%modulus x[d]=rotate(xor(x[d],x[a]),16)
            x[c]=(x[c]+x[d])%modulus x[b]=rotate(xor(x[b],x[c]),20)
            x[a]=(x[a]+x[b])%modulus x[d]=rotate(xor(x[d],x[a]),24)
            x[c]=(x[c]+x[d])%modulus x[b]=rotate(xor(x[b],x[c]),25)
        end
        for i=1,10 do
            quarter(1,5,9,13) quarter(2,6,10,14) quarter(3,7,11,15) quarter(4,8,12,16)
            quarter(1,6,11,16) quarter(2,7,12,13) quarter(3,8,9,14) quarter(4,5,10,15)
        end
        local out={} for i=1,16 do out[i]=bytes32((x[i]+s[i])%modulus) end
        return concat(out)
    end
    local function limbs(bytes)
        local out={} for i=1,10 do out[i]=0 end
        local acc,bits,index=0,0,1
        for i=1,#bytes do
            acc=acc+byte(bytes,i)*2^bits bits=bits+8
            if bits>=13 then out[index]=acc%8192 index=index+1 acc=floor(acc/8192) bits=bits-13 end
        end
        if bits>0 then out[index]=acc end
        return out
    end
    local function poly1305(message,key)
        local clamped={}
        for i=1,16 do
            local b=byte(key,i)
            if i%4==0 then b=b%16 elseif i==5 or i==9 or i==13 then b=b-b%4 end
            clamped[i]=char(b)
        end
        local r=limbs(concat(clamped))
        local h={} for i=1,10 do h[i]=0 end
        for start=1,#message,16 do
            local n=limbs(sub(message,start,start+15)) n[10]=n[10]+2048
            for i=1,10 do h[i]=h[i]+n[i] end
            local d={} for i=1,10 do d[i]=0 end
            for i=1,10 do for j=1,10 do
                local at=i+j-1
                if at>10 then d[at-10]=d[at-10]+5*h[i]*r[j] else d[at]=d[at]+h[i]*r[j] end
            end end
            -- Base 2^13, modulus 2^130-5. Products stay below 2^36.
            for round=1,3 do
                for i=1,9 do local carry=floor(d[i]/8192) d[i]=d[i]%8192 d[i+1]=d[i+1]+carry end
                local carry=floor(d[10]/8192) d[10]=d[10]%8192 d[1]=d[1]+carry*5
            end
            h=d
        end
        local ge=true
        for i=10,2,-1 do if h[i]~=8191 then ge=false break end end
        if ge and h[1]>=8187 then h[1]=h[1]-8187 for i=2,10 do h[i]=0 end end
        local raw,acc,bits,index={},0,0,1
        for i=1,10 do
            acc=acc+h[i]*2^bits bits=bits+13
            while bits>=8 and index<=16 do raw[index]=acc%256 index=index+1 acc=floor(acc/256) bits=bits-8 end
        end
        local out,carry={},0
        for i=1,16 do local value=raw[i]+byte(key,i+16)+carry out[i]=char(value%256) carry=floor(value/256) end
        return concat(out)
    end
    local function pad16(s) return s..string.rep(char(0),(-#s)%16) end
    local fast_poly
    if type_(buffer_)=="table" and type_(buffer_.readu32)=="function"
        and type_(buffer_.copy)=="function" and type_(buffer_.create)=="function"
        and type_(bit32)=="table" and type_(bit32.bor)=="function" and type_(bit32.lrotate)=="function" then
        fast_poly=(function()
            -- LUARIS_FAST_POLY1305
        end)()
        fast_block=(function()
            -- LUARIS_FAST_CHACHA20
        end)()
    end
    -- An ENCRYPT site in a loop or hot function runs every pass. Reuse its compiled
    -- program only for the same ciphertext, nonce, key and context; others re-check.
    local programs={}
    return function(ciphertext,nonce,k,mode,result_kind,authenticated_context)
        if type_(ciphertext)~="string" or #ciphertext<16 or type_(nonce)~="string" or #nonce~=12 then failure("AUTH") end
        local key=keybytes(k,mode)
        local cached=result_kind==3 and programs[ciphertext]
        if cached and cached[1]==key and cached[2]==nonce and cached[3]==authenticated_context then return cached[4]() end
        local body,tag=sub(ciphertext,1,-17),sub(ciphertext,-16)
        local aad=authenticated_context or "Luaris macro v3"
        local message=pad16(aad)..pad16(body)..bytes64(#aad)..bytes64(#body)
        local authentication_key=sub(block(key,nonce,0),1,32)
        local actual
        if fast_poly then
            actual=buffer_.tostring(fast_poly(buffer_.fromstring(message),buffer_.fromstring(authentication_key)))
        else
            actual=poly1305(message,authentication_key)
        end
        local mismatch=0
        for i=1,16 do mismatch=mismatch+xor(byte(actual,i),byte(tag,i)) end
        if mismatch~=0 then failure("AUTH") end
        -- Authentication completes before any plaintext reaches the caller.
        local plain
        if fast_block then
            local out=buffer_.fromstring(body)
            for start=0,#body-1,64 do
                local stream=buffer_.fromstring(block(key,nonce,floor(start/64)+1))
                local length=math.min(64,#body-start)
                local words=length-length%4
                for i=0,words-1,4 do buffer_.writeu32(out,start+i,xor(buffer_.readu32(out,start+i),buffer_.readu32(stream,i))) end
                for i=words,length-1 do buffer_.writeu8(out,start+i,xor(buffer_.readu8(out,start+i),buffer_.readu8(stream,i))) end
            end
            plain=buffer_.tostring(out)
        else
            local out={}
            for start=1,#body,64 do
                local stream=block(key,nonce,floor((start-1)/64)+1)
                for i=start,math.min(start+63,#body) do out[i]=char(xor(byte(body,i),byte(stream,i-start+1))) end
            end
            plain=concat(out)
        end
        if result_kind==1 then return tonumber_(plain) end
        if result_kind==2 then
            if type_(buffer_)~="table" or type_(buffer_.fromstring)~="function" then error_("LUARIS_BUFFER_UNAVAILABLE",0) end
            return buffer_.fromstring(plain)
        end
        if result_kind==3 then
            if type_(load_)~="function" then error_("LUARIS_LOAD_UNAVAILABLE",0) end
            local program,reason=load_(plain)
            if not program then error_(reason,0) end
            programs[ciphertext]={key,nonce,authenticated_context,program}
            return program()
        end
        return plain
    end
end)()
