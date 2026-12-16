// NativeEnrollment.tsx | infrastructure_files/native/dashboard/NativeEnrollment.tsx | rev 4.1.0
"use client";

import { Modal, ModalContent } from "@components/modal/Modal";
import type { CSSProperties } from "react";
import type { SetupKey } from "@/interfaces/SetupKey";

type EnrollmentProps = {
  title?: string;
  header?: boolean;
  footer?: boolean;
  tabAlignment?: "center" | "start" | "end";
  user?: { given_name?: string };
  isUserDevice?: boolean;
  showOnlyRoutingPeerOS?: boolean;
  hostname?: string;
  autoGroups?: string[];
  resolveAutoGroups?: () => Promise<string[]>;
  keyName?: string;
  setupKey?: string;
  onSetupKeyGenerated?: (key: SetupKey) => void;
};

type Props = EnrollmentProps & {
  showClose?: boolean;
  className?: string;
  style?: CSSProperties;
};

// Host enrollment is attended on the device. Deliberately do not read,
// generate or render a key supplied by any of the surrounding peer views.
export function SetupModalContent({ header = true }: Readonly<EnrollmentProps>) {
  return (
    <section className="flex flex-col gap-4 p-6 text-sm leading-6">
      {header && <h2 className="text-lg font-medium">Enroll a Linux peer</h2>}
      <ol className="list-decimal pl-5 space-y-2">
        <li>Ask the site operator to install the matching NetBranch client and daemon on this device.</li>
        <li>
          Confirm the operator has installed the approved trust files{" "}
          <code>/etc/netbranch-portal/portal.json</code> and{" "}
          <code>/etc/netbranch-portal/ca.pem</code>.
        </li>
        <li>
          From a local terminal run <code>netbranch up --management-url</code>{" "}
          followed by the exact HTTPS Management origin in the profile.
          Complete the approval in that terminal.
        </li>
        <li>Return to Peers and confirm the device is online in the intended account.</li>
      </ol>
      <p>Server SSH and desktop access require separate approval and local opt-in on the destination.</p>
      <div className="flex flex-wrap gap-4 underline">
        <a href="https://github.com/bitwisexornot/netbranch/blob/main/client/PORTAL.md"
           target="_blank" rel="noopener noreferrer">Enrollment guide</a>
        <a href="https://github.com/bitwisexornot/netbranch/blob/main/docs/Host_Access.md"
           target="_blank" rel="noopener noreferrer">Host access guide</a>
      </div>
    </section>
  );
}

export default function SetupModal({
  showClose = true, className, style,
}: Readonly<Props>) {
  return (
    <ModalContent flow="peer_setup" data-testid="setup-netbranch-modal"
                  showClose={showClose} className={className} style={style}>
      <SetupModalContent />
    </ModalContent>
  );
}

// Keep the caller in its draft until an operator commissions a real resource.
// A help link cannot trigger the old completion callback or mint credentials.
export function ClustersModal({ open, onOpenChange }: Readonly<{
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onFinish?: (domain: string) => void;
}>) {
  return (
    <Modal open={open} onOpenChange={onOpenChange}>
      <ModalContent>
        <section className="flex flex-col gap-4 p-6 text-sm leading-6">
          <h2 className="text-lg font-medium">Private application access</h2>
          <p>
            Ask the site operator to commission a private resource with an
            approved peer, backend address, TLS identity and resource audience.
            Public proxy clusters cannot be created from this Dashboard.
          </p>
          <a href="https://github.com/bitwisexornot/netbranch/blob/main/docs/COMMISSIONING.md"
             className="underline" target="_blank" rel="noopener noreferrer">
            Site commissioning guide
          </a>
        </section>
      </ModalContent>
    </Modal>
  );
}
