"""GraphQL documents for the Strobes public endpoint (/api/public/graphql/).

Mutation documents must contain the mutation field name verbatim — the backend's
MasterKey allowlist (strobes/connectors/permissions.py) matches on it.
"""

ASSET_LIST = """
  id name target type sensitivity exposed riskScore hostname ipaddress
  created updated tags { name }
"""
ASSET_DETAIL = ASSET_LIST + """
  os cpe macAddress region accountId resourceId cloudType defaultBranch
  latestReleaseTag lastCommittedOn webserver technologyUsed waf cdn asn
  packageCount isActive fields sensitivityReasoning exposureReasoning
"""
BUG_LIST = """
  id title severity state bugLevel cvss epssScore dueDate slaViolated
  exploitAvailable patchAvailable prioritizationScore created updated
  asset { id name }
"""
BUG_DETAIL = BUG_LIST + """
  description mitigation stepsToReproduce evidence cvssV3 cvssV3AttackVector
  cvssV4 cvssV4AttackVector attackVector zeroDayAvailable isWormable cisaDueDate
  exploitInfo patchInfo hostname ipaddress port links fields
  cve { cveId title cvss } cwe { cweId type } bugTags { name }
  engagements { id name }
"""
ENGAGEMENT = """
  id engagementCustomId name state parentState customStatus { id status }
  scheduledDate deliveryDate subscribedServices
  isSelfManagedEngagement isAgenticAssessment engagementCompletion assessmentsCount
  assignees { email firstName lastName }
  createdBy { email firstName lastName }
  created updated fields
"""
COMMENT = "id comment internal created bugId engagementId commentedBy { email firstName lastName }"

ASSETS = f"""
query AllAssets($org: UUID, $q: String, $page: Int, $size: Int, $order: [String]) {{
  allAssets(organizationId: $org, searchQuery: $q, page: $page, pageSize: $size,
            orderBy: $order) {{
    hasNext objects {{ {ASSET_LIST} }}
  }}
}}"""

ASSET_GET = f"""
query GetAsset($org: UUID, $q: String) {{
  allAssets(organizationId: $org, searchQuery: $q, page: 1, pageSize: 1) {{
    objects {{ {ASSET_DETAIL} }}
  }}
}}"""

BUGS = f"""
query AllBugs($org: UUID, $q: String, $page: Int, $size: Int, $order: [String]) {{
  allBugs(organizationId: $org, searchQuery: $q, page: $page, pageSize: $size,
          orderBy: $order) {{
    hasNext objects {{ {BUG_LIST} }}
  }}
}}"""

BUG_IDS = """
query BugIds($org: UUID, $q: String, $size: Int) {
  allBugs(organizationId: $org, searchQuery: $q, page: 1, pageSize: $size) {
    hasNext objects { id }
  }
}"""

BUG_GET = f"""
query GetBug($org: UUID, $q: String) {{
  allBugs(organizationId: $org, searchQuery: $q, page: 1, pageSize: 1) {{
    objects {{ {BUG_DETAIL} }}
  }}
}}"""

ENGAGEMENTS = f"""
query AllEngagements($org: UUID, $q: String, $page: Int, $size: Int, $order: [String]) {{
  allEngagements(organizationId: $org, searchQuery: $q, page: $page, pageSize: $size,
                 orderBy: $order) {{
    totalCount hasNext objects {{ {ENGAGEMENT} }}
  }}
}}"""

COMMENTS = f"""
query AllComments($org: UUID!, $bug: Int, $eng: UUID, $page: Int, $size: Int) {{
  allComments(organizationId: $org, bugId: $bug, engagementId: $eng, page: $page,
              pageSize: $size) {{
    totalCount hasNext objects {{ {COMMENT} }}
  }}
}}"""

CUSTOM_FIELDS = """
query CustomFields($org: UUID!, $module: CustomFieldModule!) {
  customFields(organizationId: $org, module: $module) {
    slug name description fieldType options isRequired isEditable
  }
}"""

# ------------------------------------------------------------------ mutations
CREATE_ASSET = f"""
mutation CreateAsset($org: UUID, $name: String, $type: Int, $url: String,
    $hostname: String, $ip: String, $sensitivity: Int, $exposed: Int, $tags: [String],
    $cloudType: Int, $customFields: GenericScalar) {{
  createAsset(organizationId: $org, name: $name, type: $type, url: $url,
      hostname: $hostname, ipaddress: $ip, sensitivity: $sensitivity, exposed: $exposed,
      tags: $tags, cloudType: $cloudType, customFields: $customFields) {{
    asset {{ {ASSET_LIST} fields }}
  }}
}}"""

ASSET_IDS = """
query AssetIds($org: UUID, $q: String, $size: Int) {
  allAssets(organizationId: $org, searchQuery: $q, page: 1, pageSize: $size) {
    hasNext objects { id }
  }
}"""

ASSET_CUSTOM_FIELDS = f"""
mutation AssetCustomFields($org: UUID!, $q: String!, $fields: GenericScalar!) {{
  bulkUpdateAssetCustomFieldMutation(organizationId: $org, searchQuery: $q,
                                     fields: $fields) {{
    asset {{ {ASSET_LIST} fields }}
  }}
}}"""

BUG_CREATE = f"""
mutation BugCreate($org: UUID!, $title: String!, $description: String!, $level: Int!,
    $severity: Int, $assets: [Int], $mitigation: String, $steps: String,
    $evidence: String, $cves: [String], $cwes: [Int], $tags: [String],
    $engagement: String, $web: JSONString, $code: JSONString, $mobile: JSONString,
    $network: JSONString, $cloud: JSONString, $package: JSONString, $cvssV3: Float,
    $customFields: JSONString) {{
  bugCreate(organizationId: $org, title: $title, description: $description,
      bugLevel: $level, severity: $severity, selectedAssets: $assets,
      mitigation: $mitigation, stepsToReproduce: $steps, evidence: $evidence,
      cveList: $cves, cweList: $cwes, tags: $tags, engagementId: $engagement,
      web: $web, code: $code, mobile: $mobile, network: $network, cloud: $cloud,
      package: $package, cvssV3: $cvssV3, customFields: $customFields) {{
    bug {{ {BUG_LIST} fields }}
  }}
}}"""

BUG_BULK_UPDATE = """
mutation BugBulkUpdate($org: UUID!, $q: String, $state: Int, $severity: Int) {
  bugBulkUpdate(organizationId: $org, searchQuery: $q, state: $state, severity: $severity) {
    bugs { id title state severity }
  }
}"""

BUG_CUSTOM_FIELDS = f"""
mutation BugCustomFields($org: UUID!, $q: String!, $fields: GenericScalar!) {{
  bugBulkUpdateCustomFields(organizationId: $org, searchQuery: $q, fields: $fields) {{
    bugs {{ {BUG_LIST} fields }}
    matchedCount
    queued
  }}
}}"""

ADD_BUG_COMMENT = f"""
mutation AddBugComment($org: UUID!, $bug: Int!, $comment: String!, $internal: Boolean) {{
  addBugComment(organizationId: $org, bugId: $bug, comment: $comment, internal: $internal) {{
    comment {{ {COMMENT} }}
  }}
}}"""

CREATE_ENGAGEMENT = f"""
mutation CreateEngagement($org: UUID, $name: String, $scheduled: Date, $delivery: Date,
    $services: [String], $plans: Int, $selfManaged: Boolean, $assessment: JSONString,
    $summary: String, $fields: JSONString, $documents: [Int]) {{
  createEngagement(organizationId: $org, name: $name, scheduledDate: $scheduled,
      deliveryDate: $delivery, subscribedServices: $services, plans: $plans,
      isSelfManaged: $selfManaged, assessmentData: $assessment,
      executiveSummary: $summary, fields: $fields, documentIds: $documents) {{
    engagement {{ {ENGAGEMENT} }}
  }}
}}"""

UPDATE_ENGAGEMENT = f"""
mutation UpdateEngagement($org: UUID!, $id: UUID!, $state: Int, $customStatus: Int) {{
  updateEngagement(organizationId: $org, engagementId: $id, state: $state,
                   customStatus: $customStatus) {{
    engagement {{ {ENGAGEMENT} }}
  }}
}}"""

# Separate from UPDATE_ENGAGEMENT so status changes keep working on servers whose
# updateEngagement has no `fields` argument yet.
UPDATE_ENGAGEMENT_FIELDS = f"""
mutation UpdateEngagementFields($org: UUID!, $id: UUID!, $state: Int, $customStatus: Int,
    $fields: JSONString) {{
  updateEngagement(organizationId: $org, engagementId: $id, state: $state,
                   customStatus: $customStatus, fields: $fields) {{
    engagement {{ {ENGAGEMENT} }}
  }}
}}"""

ADD_ENGAGEMENT_COMMENT = f"""
mutation AddEngagementComment($org: UUID!, $eng: UUID!, $comment: String!) {{
  addEngagementComment(organizationId: $org, engagementId: $eng, comment: $comment) {{
    comment {{ {COMMENT} }}
  }}
}}"""

TEMPLATE = "id templateName mode type isActive isEditable customFields created updated"

TEMPLATES = f"""
query AllTemplates($org: UUID!, $id: Int, $q: String, $page: Int, $size: Int) {{
  allTemplates(organizationId: $org, templateId: $id, searchQuery: $q, page: $page,
               pageSize: $size) {{
    totalCount hasNext objects {{ {TEMPLATE} }}
  }}
}}"""

TEMPLATE_DETAIL = f"""
query Template($org: UUID!, $id: Int) {{
  allTemplates(organizationId: $org, templateId: $id, pageSize: 1) {{
    objects {{ {TEMPLATE} html }}
  }}
}}"""

DEFAULT_TEMPLATES = """
query DefaultTemplates($org: UUID!) { defaultTemplates(organizationId: $org) }"""

REPORT = """
  id reportName exportId status file hasPassword created
  user { email firstName lastName } template { id templateName }
"""

REPORTS = f"""
query AllReports($org: UUID!, $q: String, $page: Int, $size: Int) {{
  allReports(organizationId: $org, searchQuery: $q, page: $page, pageSize: $size) {{
    totalCount hasNext objects {{ {REPORT} }}
  }}
}}"""

DOWNLOAD_REPORT = f"""
query DownloadReport($org: UUID!, $id: UUID!) {{
  downloadReport(organizationId: $org, exportId: $id) {{ {REPORT} }}
}}"""

PREVIEW_REPORT = """
query PreviewReport($org: UUID!, $template: Int!, $name: String!, $q: String, $aq: String,
    $custom: JSONString) {
  previewReport(organizationId: $org, templateId: $template, reportName: $name,
                searchQuery: $q, assetSearchQuery: $aq, customData: $custom)
}"""

GENERATE_REPORT = """
mutation GenerateReport($org: UUID!, $template: Int!, $name: String!, $q: String,
    $aq: String, $engagement: UUID, $custom: JSONString, $password: String) {
  generateReport(organizationId: $org, templateId: $template, reportName: $name,
                 searchQuery: $q, assetSearchQuery: $aq, engagementId: $engagement,
                 customData: $custom, password: $password) {
    reports exportId passwordRequired
  }
}"""
