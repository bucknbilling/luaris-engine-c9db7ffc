local function classify(n)
  if n < 0 then
    return "negative"
  elseif n == 0 then
    return "zero"
  else
    local acc = 1
    while n > 1 do
      acc = acc * n
      n = n - 1
    end
    return acc
  end
end
print(classify(-3), classify(0), classify(5))
return classify(5)
