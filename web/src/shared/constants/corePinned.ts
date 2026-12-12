export const PINNED_CORE_VERSION = "1.0.0";
export const PINNED_CORE_WHEEL_SHA256 =
  "fa2ea3bdb7e01d0c7e19cb9b150ae1dbcee0110ad94e37bebb3c97c4d94734ae";

export const SAMPLE_SYNTHETIC_TELEMETRY: Record<string, unknown> = {
  cloudtrail_trails: [
    {
      name: "synthetic-org-trail",
      management_events: true,
      read_write_type: "All",
      data_events_s3: false,
    },
  ],
  vpc_flow_logs: [
    {
      name: "synthetic-vpc-flow",
      enabled: true,
      traffic_type: "ALL",
    },
  ],
  required_fields_logged: ["userIdentity", "sourceIPAddress", "eventTime", "srcaddr", "dstport"],
  detection_rules: [
    { rule_id: "DET-IAM-ASSUME", matches_actions: ["sts:AssumeRole"], status: "ACTIVE" },
    { rule_id: "DET-NET-SSH", matches_actions: ["tcp/22"], status: "ACTIVE" },
  ],
};
