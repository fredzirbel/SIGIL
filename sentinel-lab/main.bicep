// A small Microsoft Sentinel workspace to test SIGIL's queries on real tables.
// The 31-day free trial (10 GB a day) starts when this is deployed.
param location string = resourceGroup().location
param workspaceName string = 'sigil-lab'

@description('Object ID of the person who runs check.py')
param userId string

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: workspaceName
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    // Stops taking in data at 100 MB a day, far below the free amount.
    workspaceCapping: { dailyQuotaGb: json('0.1') }
  }
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = {
  scope: workspace
  name: 'default'
  properties: {}
}

// What check.py sends: one stream for each table.
var streams = {
  SecurityEvent: {
    TimeGenerated: 'datetime'
    EventID: 'int'
    Activity: 'string'
    Channel: 'string'
    EventSourceName: 'string'
    Computer: 'string'
    NewProcessName: 'string'
    NewProcessId: 'string'
    CommandLine: 'string'
    ParentProcessName: 'string'
    ProcessId: 'string'
    SubjectUserName: 'string'
    SubjectDomainName: 'string'
    SubjectUserSid: 'string'
    SubjectLogonId: 'string'
  }
  ASimProcessEventLogs: {
    TimeGenerated: 'datetime'
    EventStartTime: 'datetime'
    EventEndTime: 'datetime'
    EventCount: 'int'
    EventType: 'string'
    EventResult: 'string'
    EventProduct: 'string'
    EventVendor: 'string'
    EventSchemaVersion: 'string'
    DvcHostname: 'string'
    ActorUsername: 'string'
    TargetUsername: 'string'
    ActingProcessName: 'string'
    TargetProcessName: 'string'
    TargetProcessCommandLine: 'string'
  }
  ASimRegistryEventLogs: {
    TimeGenerated: 'datetime'
    EventStartTime: 'datetime'
    EventEndTime: 'datetime'
    EventCount: 'int'
    EventType: 'string'
    EventResult: 'string'
    EventProduct: 'string'
    EventVendor: 'string'
    EventSchemaVersion: 'string'
    DvcHostname: 'string'
    ActorUsername: 'string'
    ActingProcessName: 'string'
    RegistryKey: 'string'
    RegistryValue: 'string'
    RegistryValueData: 'string'
  }
  ASimNetworkSessionLogs: {
    TimeGenerated: 'datetime'
    EventStartTime: 'datetime'
    EventEndTime: 'datetime'
    EventCount: 'int'
    EventType: 'string'
    EventResult: 'string'
    EventProduct: 'string'
    EventVendor: 'string'
    EventSchemaVersion: 'string'
    DvcHostname: 'string'
    NetworkDirection: 'string'
    SrcIpAddr: 'string'
    DstIpAddr: 'string'
    DstPortNumber: 'int'
    SrcAppName: 'string'
    SrcAppType: 'string'
    SrcUsername: 'string'
  }
  AWSCloudTrail: {
    TimeGenerated: 'datetime'
    AwsRequestId_: 'string'
    EventName: 'string'
    EventSource: 'string'
    UserIdentityType: 'string'
    UserIdentityArn: 'string'
    ResponseElements: 'string'
    SourceIpAddress: 'string'
  }
}

resource rule 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: '${workspaceName}-logs'
  location: location
  kind: 'Direct'
  properties: {
    streamDeclarations: toObject(
      items(streams),
      table => 'Custom-${table.key}',
      table => { columns: map(items(table.value), column => { name: column.key, type: column.value }) }
    )
    destinations: {
      logAnalytics: [{ name: 'workspace', workspaceResourceId: workspace.id }]
    }
    dataFlows: map(items(streams), table => {
      streams: ['Custom-${table.key}']
      destinations: ['workspace']
      transformKql: 'source'
      outputStream: 'Microsoft-${table.key}'
    })
  }
  dependsOn: [sentinel]
}

// "Monitoring Metrics Publisher" on this one rule: enough to send logs, nothing else.
resource sender 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: rule
  name: guid(rule.id, userId)
  properties: {
    principalId: userId
    principalType: 'User'
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      '3913510d-42f4-4e42-8a64-420c390055eb'
    )
  }
}

output endpoint string = rule.properties.endpoints.logsIngestion
output ruleId string = rule.properties.immutableId
output workspaceId string = workspace.properties.customerId
