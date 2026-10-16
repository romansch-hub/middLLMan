import { Navigate, Route, Routes } from "react-router-dom";
import Landing from "./pages/Landing";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import Providers from "./pages/Providers";
import Teams from "./pages/Teams";
import Keys from "./pages/Keys";
import Invitations from "./pages/Invitations";
import Budgets from "./pages/Budgets";
import QoS from "./pages/QoS";
import SecurityOverview from "./pages/SecurityOverview";
import SecurityPolicies from "./pages/SecurityPolicies";
import SecurityAudit from "./pages/SecurityAudit";
import SecurityCatalog from "./pages/SecurityCatalog";
import SSO from "./pages/SSO";
import License from "./pages/License";
import Admins from "./pages/Admins";
import Inventory from "./pages/Inventory";
import Posture from "./pages/Posture";
import Redteam from "./pages/Redteam";
import NLPolicies from "./pages/NLPolicies";
import Intent from "./pages/Intent";
import Alerts from "./pages/Alerts";
import Compliance from "./pages/Compliance";
import Invite from "./pages/Invite";
import Me from "./pages/Me";
import UserLogin from "./pages/UserLogin";
import NotFound from "./pages/NotFound";
import ProtectedRoute from "./components/ProtectedRoute";
import DashboardLayout from "./components/DashboardLayout";

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/login" element={<Login />} />
      <Route path="/user-login" element={<UserLogin />} />
      <Route path="/invite" element={<Invite />} />
      <Route path="/invite/:token" element={<Invite />} />
      <Route path="/me" element={<Me />} />
      <Route
        path="/app"
        element={
          <ProtectedRoute>
            <DashboardLayout />
          </ProtectedRoute>
        }
      >
        <Route index element={<Overview />} />
        <Route path="upstreams" element={<Providers />} />
        <Route path="teams" element={<Teams />} />
        <Route path="keys" element={<Keys />} />
        <Route path="settings/invitations" element={<Invitations />} />
        <Route path="budgets" element={<Budgets />} />
        <Route path="usage" element={<QoS />} />
        <Route path="security" element={<SecurityOverview />} />
        <Route path="security/policies" element={<SecurityPolicies />} />
        <Route path="security/audit" element={<SecurityAudit />} />
        <Route path="security/catalog" element={<SecurityCatalog />} />
        <Route path="inventory" element={<Inventory />} />
        <Route path="posture" element={<Posture />} />
        <Route path="redteam" element={<Redteam />} />
        <Route path="policies/nl" element={<NLPolicies />} />
        <Route path="intent" element={<Intent />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="compliance" element={<Compliance />} />
        <Route path="settings/sso" element={<SSO />} />
        <Route path="settings/license" element={<License />} />
        <Route path="settings/admins" element={<Admins />} />
        <Route path="sso" element={<Navigate to="/app/settings/sso" replace />} />
      </Route>
      <Route path="*" element={<NotFound />} />
    </Routes>
  );
}
