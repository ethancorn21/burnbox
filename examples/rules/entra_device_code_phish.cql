authenticationProtocol="deviceCode" resultType="0"
| not (deviceDetail.isManaged="true" and deviceDetail.isCompliant="true")
| !cidr(field=ipAddress, subnet="198.51.100.0/24")
