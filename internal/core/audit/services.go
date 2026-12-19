package audit

import "strings"

// serviceTypes maps the names services declare to authz (and use in
// their IAM actions) to CTS's service_type. IAM's and STS's traces are
// IAM's, as Huawei's examples show; KMS, CSMS and KPS are DEW's, as CTS's
// best practice filters them.
var serviceTypes = map[string]string{
	"ecs": "ECS", "evs": "EVS", "ims": "IMS",
	"vpc": "VPC", "eip": "EIP", "nat": "NAT", "elb": "ELB",
	"obs": "OBS", "rds": "RDS",
	"iam": "IAM", "sts": "IAM", "eps": "EPS", "cts": "CTS", "rms": "RMS",
	"kms": "DEW", "csms": "DEW", "kps": "DEW",
}

// ServiceType returns CTS's service_type for a service's authz name
// ("vpc" is "VPC", "csms" is "DEW"). A name it does not know is
// upper-cased; "" stays "".
func ServiceType(authzName string) string {
	if t, ok := serviceTypes[authzName]; ok {
		return t
	}
	return strings.ToUpper(authzName)
}

// ServiceFor returns CTS's service_type for a request served by routes of
// the authz service authzName that checked actions. EIP's routes declare
// VPC's name (their URNs and classic grants are VPC's), so a request that
// checked an "eip:" action is EIP's whatever its routes' name.
func ServiceFor(authzName string, actions []string) string {
	for _, a := range actions {
		if strings.HasPrefix(a, "eip:") {
			return serviceTypes["eip"]
		}
	}
	return ServiceType(authzName)
}
