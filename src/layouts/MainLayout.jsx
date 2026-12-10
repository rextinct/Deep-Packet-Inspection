import Navbar from "../components/Navbar";

export default function MainLayout({ children, backend, ...nav }) {
  return (
    <>
      <Navbar {...nav} backend={backend} />
      {backend.error && <div className="error-banner" role="alert">{backend.error}</div>}
      <main>{children}</main>
    </>
  );
}
