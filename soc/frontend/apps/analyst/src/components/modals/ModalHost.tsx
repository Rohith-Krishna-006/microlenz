import { Modal } from "@/components/common/Modal";
import {
  EscalateModal,
  ResolveModal,
  SmeReviewModal,
  TransferModal,
} from "@/components/modals/IncidentModals";
import {
  EscalationRespondModal,
  EscalationUpdateModal,
  SmeDecisionModal,
} from "@/components/modals/EscalationModals";
import {
  SirDeliveredModal,
  SirEditorModal,
  SirEmailModal,
  SirGenerateModal,
  SirSentModal,
} from "@/components/modals/ReportModals";
import { css } from "@/lib/css";
import { useAppStore } from "@/store/appStore";

export function ModalHost() {
  const t = useAppStore((s) => s.modal);
  const A = useAppStore((s) => s.sessionExpired);
  const e = useAppStore((s) => s.setSessionExpired);
  const r = useAppStore((s) => s.closeModal);
  const n = useAppStore((s) => s.showToast);
  let i = null;
  if (A) {
    i = (
      <>
        <h3 style={css("margin-top:0")}>Session ended</h3>
        <p>
          AUTH-440 · Your session timed out. Log in again to continue. Nothing
          was lost.
        </p>
        <button
          className="btn"
          autoFocus={true}
          onClick={() => {
            e(false);
            r();
            n("Signed back in");
          }}
        >
          Log in
        </button>
      </>
    );
  } else if (t) {
    switch (t.kind) {
      case "transfer":
        i = <TransferModal id={t.id} key={t.id} />;
        break;
      case "escalate":
        i = <EscalateModal id={t.id} key={t.id} />;
        break;
      case "resolve":
        i = <ResolveModal id={t.id} key={t.id} />;
        break;
      case "escSme":
        i = <SmeReviewModal id={t.id} key={t.id} />;
        break;
      case "smeReview":
        i = <SmeDecisionModal id={t.id} decide={t.decide} key={t.id} />;
        break;
      case "sirEmail":
        i = <SirEmailModal index={t.index} key={t.index} />;
        break;
      case "sirSent":
        i = <SirSentModal index={t.index} />;
        break;
      case "delivered":
        i = <SirDeliveredModal index={t.index} />;
        break;
      case "sirShots":
        i = <SirGenerateModal id={t.id} />;
        break;
      case "sirReport":
        i = <SirEditorModal id={t.id} key={t.id} />;
        break;
      case "escSim":
        i = <EscalationUpdateModal id={t.id} esc={t.esc} key={t.id + t.esc} />;
        break;
      case "escResp":
        i = <EscalationRespondModal id={t.id} esc={t.esc} key={t.id + t.esc} />;
        break;
    }
  }
  const a = !A && !!t && (t.kind === "sirShots" || t.kind === "sirReport");
  return (
    <Modal open={A || !!t} wide={a} onBackdrop={() => !A && r()}>
      {i}
    </Modal>
  );
}
