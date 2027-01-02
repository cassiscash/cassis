export type CassisErrorKind =
  | "invalid"
  | "network"
  | "notYet"
  | "payment"
  | "storage"
  | "state"
  | "host";
export interface CassisInfo {
  nodePubkey: string;
  payeeKey: string;
  networks: string[];
  running: boolean;
}
export interface InvoiceSummary {
  paymentHash: string;
  amountMsat: number;
  expiresAt: number;
  description: string | null;
  networks: string[];
  payee: string;
  json: string;
}
export interface InvoiceRequest {
  amountMsat: number;
  networks: string[];
  description?: string | null;
  expiresInSecs: number;
}
export interface RouteHop {
  router: string;
  routerName: string;
  from: string;
  to: string;
}
export interface RouteChoice {
  network: string;
  costMsat: number;
  feeMsat: number;
  upfrontFeeMsat: number;
  expectedWaitSecs: number;
  hops: RouteHop[];
  json: string;
}
export type PaymentStatus =
  | { kind: "pending" }
  | { kind: "succeeded"; preimage: string }
  | { kind: "failed"; reason: string }
  | { kind: "refunded" };
export interface PaymentReport {
  paymentHash: string;
  status: PaymentStatus;
  route: RouteHop[];
  failure: {
    phase: "prepare" | "fund" | "execute" | "commit";
    message: string;
    hopIndex: number | null;
    hopRouter: string | null;
  } | null;
}
export interface PaymentUpdate {
  paymentHash: string;
  amountMsat: number;
  network: string;
  status: PaymentStatus;
}
export interface IncomingPayment {
  paymentHash: string;
  amountMsat: number;
  network: string;
}
export interface PaymentRecord {
  paymentHash: string;
  direction: "incoming" | "outgoing";
  amountMsat: number;
  network: string;
  at: number;
  status: PaymentStatus;
}
export interface InvoiceRecord {
  paymentHash: string;
  amountMsat: number;
  expiresAt: number;
  description: string | null;
  networks: string[];
  state: "waiting" | "settled" | "expired";
  createdAt: number;
  settledAt: number | null;
}
export interface GatewayProviders {
  gateway: string;
  preimageServers: string[];
}
export interface GatewayProfile {
  name?: string | null;
  image?: string | null;
  message?: string | null;
}
export interface GatewayAccount {
  providers: GatewayProviders;
  portal: string;
  management: string | null;
  networks: string[];
  validUntil: number;
  maxOfflineSecs: number;
}
export interface GatewayStatus {
  fiat: string[];
  fees: string | null;
}
export interface GatewayLink {
  amountMsat?: number | null;
  fiat?: string | null;
  amountFiat?: string | null;
  description?: string | null;
}
export type OrderMode = "reusable" | "singleUse";
export interface PaymentOffer {
  amountSat: number;
  description: string | null;
}
export interface PortalHello {
  session: string;
  params: Record<string, string>;
  forceResume: boolean;
  peer: string;
}
export interface PortalAction {
  name: string;
  payload: string | null;
  signals: string;
}
export interface PortalMetadata {
  name?: string | null;
  description?: string | null;
  icon?: string | null;
  singleUse: boolean;
}
export interface HtlcInfo {
  paymentHash: string;
  amountMsat: number;
  expiry: number;
  descriptor: string;
}
export interface FundRequest {
  paymentHash: string;
  amountMsat: number;
  expiry: number;
  target: string;
}
export type OutgoingStatus =
  | { kind: "pending" }
  | { kind: "claimed"; preimage: string }
  | { kind: "refunded" };
export interface HtlcWallet {
  receiveTarget(paymentHash: string, amountMsat: number, expiry: number): Promise<string>;
  cancelReceive(paymentHash: string): Promise<void>;
  verifyIncoming(htlc: HtlcInfo): Promise<void>;
  claimIncoming(htlc: HtlcInfo, preimage: string): Promise<void>;
  fund(request: FundRequest): Promise<string>;
  checkOutgoing(htlc: HtlcInfo): Promise<OutgoingStatus>;
  refundOutgoing(htlc: HtlcInfo): Promise<void>;
}
export interface CassisListener {
  onPaymentUpdate(update: PaymentUpdate): void;
  onIncoming(payment: IncomingPayment): void;
}
export interface OrderListener {
  onPage(page: string): void;
  onPaymentRequest(invoice: InvoiceSummary): void;
  onPaymentOffer(offer: PaymentOffer): void;
  onClosed(reason: string | undefined): void;
}
export interface PortalListener {
  onOpen(flow: PortalSession, hello: PortalHello): void;
  onAction(flow: PortalSession, action: PortalAction): void;
  onInvoice(flow: PortalSession, invoice: InvoiceSummary): void;
  onClosed(flow: PortalSession): void;
}
