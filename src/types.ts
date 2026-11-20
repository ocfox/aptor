export interface SubscriptionObject {
  name?: string;
  url: string;
  tag_prefix?: string;
  groups?: string[];
  exclude?: string | string[];
  include?: string | string[];
  rename?: boolean;
}

export type SubscriptionInput = string | SubscriptionObject;

export interface NormalizedSubscription {
  name?: string;
  url: string;
  tag_prefix?: string;
  groups: string[];
  exclude?: string[];
  include?: string[];
  rename?: boolean;
}

export interface CustomNodeObject {
  node?: string;
  uri?: string;
  tag?: string;
  detour?: string;
  groups?: string[];
  [key: string]: any;
}

export type CustomNodeInput = string | CustomNodeObject | Record<string, any>;

export interface RelayConfig {
  url?: string;
  token?: string;
}

export interface UrltestConfig {
  tag?: string;
  url?: string;
  interval?: string;
  tolerance?: number;
}

export interface Profile {
  name?: string;
  token?: string;
  secret_key?: string;
  subscriptions?: SubscriptionInput[];
  custom_nodes?: CustomNodeInput[];
  nodes?: CustomNodeInput[];
  template?: Record<string, any>;
  inbound_mode?: 'tun' | 'tproxy' | string;
  default_outbound?: string;
  group_defaults?: Record<string, string>;
  rename?: boolean;
  urltest?: boolean | UrltestConfig;
  relay?: RelayConfig;
  rules?: Record<string, any>[];
  rule_set?: Record<string, any>[];
  rule_sets?: Record<string, any>[];
}

export interface AppConfig {
  relay?: RelayConfig;
  profiles: Profile[] | Record<string, Profile>;
  template?: Record<string, any>;
}

export interface NormalizedAppConfig {
  relay?: RelayConfig;
  profiles: Profile[];
  template?: Record<string, any>;
}

export interface Env {
  CONFIG?: string;
  [key: string]: any;
}
