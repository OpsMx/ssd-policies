package opsmx
import future.keywords.in

default exception_list = []
default exception_count = 0

policy_name = input.metadata.policyName
policy_category = replace(input.metadata.policyCategory, " ", "_")
exception_list = input.metadata.exception[policy_category]

scan_account = input.metadata.ssd_secret.opsmximagelicensescan.name

default license_count = 0
default critical_severity_licenses = []

image_sha = replace(input.metadata.image_sha, ":", "-")
complete_url = concat("",[input.metadata.toolchain_addr,"api/v1/scanResult?fileName=", image_sha, "-imageLicenseScanResult.json&scanOperation=imagelicensescan"])
download_url = concat("",["tool-chain/api/v1/scanResult?fileName=", image_sha, "-imageLicenseScanResult.json&scanOperation=imagelicensescan"] )

request = {
		"method": "GET",
		"url": complete_url
}

response = http.send(request)

# Remediation advice ToolChain stores in the report once per license (LicenseAdvice),
# referenced from each license entry by AdviceKey.
license_advice := object.get(response.body, "LicenseAdvice", {})

# license_suggestion returns the stored advice for a license, or the generic suggestion
# when there is none.
license_suggestion(key) = sugg {
	sugg := license_advice[key].Suggestion
	sugg != ""
} else = "Please associate appropriate licenses with code repository and its package dependencies."
results := response.body.Results

licenses = [{
    "Target": results[idx1].Target,
    "Severity": results[idx1].Licenses[idx2].Severity,
    "Category": results[idx1].Licenses[idx2].Category,
    "PkgName": results[idx1].Licenses[idx2].PkgName,
    "Name": results[idx1].Licenses[idx2].Name,
    "FilePath": results[idx1].Licenses[idx2].FilePath,
    "AdviceKey": object.get(results[idx1].Licenses[idx2], "AdviceKey", "")
} |
    some idx1
    count(results[idx1].Licenses) > 0
    some idx2
]

license_count = count(licenses)

deny[{"alertTitle": title, "alertMsg": msg, "suggestion": sugg, "error": error, "fileApi": download_url, "exception": "", "alertStatus": alertStatus, "accountName": scan_account}]{
		license_count == 0
		title := "Artifact License Scan: No license found."
		msg := "Artifact License Scan: No license found to be associated with artifact."
		sugg := "Please associate appropriate license with artifact to be able to evaluate quality of license."
		error := "No licenses found to be associated with artifact."
		alertStatus := "error"
}

critical_severity_licenses = [licenses[idx] | licenses[idx].Severity == "CRITICAL"]
critical_severity_licenses_with_exception = [critical_severity_licenses[idx] | critical_severity_licenses[idx].Name in exception_list]
critical_severity_licenses_without_exception = [critical_severity_licenses[idx] | not critical_severity_licenses[idx].Name in exception_list] 


deny[{"alertTitle": title, "alertMsg": msg, "suggestion": sugg, "error": error, "fileApi": download_url, "exception": "", "alertStatus": alertStatus, "accountName": scan_account}]{
		count(critical_severity_licenses_without_exception) > 0
		some i in critical_severity_licenses_without_exception
		title := sprintf("Artifact License Scan: Target: %v / Package: %v/ License: %v/ Category: %v", [i.Target, i.PkgName, i.Name, i.Category])
		msg := sprintf("Artifact License Scan: Critical Severity License: %v found to be associated with package %v in artifact.",[i.Name, i.PkgName])
		sugg := license_suggestion(i.AdviceKey)
		error := ""
		alertStatus := "active" 
		exception := ""
}

deny[{"alertTitle": title, "alertMsg": msg, "suggestion": sugg, "error": error, "fileApi": download_url, "exception": exception_cause, "alertStatus": alertStatus, "accountName": scan_account}]{
		count(critical_severity_licenses_with_exception) > 0
		some j in critical_severity_licenses_with_exception
		title := sprintf("Artifact License Scan: Target: %v / Package: %v/ License: %v/ Category: %v", [j.Target, j.PkgName, j.Name, j.Category])
		msg := sprintf("Artifact License Scan: Critical Severity License: %v found to be associated with package %v in artifact.",[j.Name, j.PkgName])
		sugg := license_suggestion(j.AdviceKey)
		error := ""
		exception_cause := j.Name
		alertStatus = "exception"
}
