import Navbar from "../components/Navbar";

export default function MainLayout({ children, ...nav }) {
  return (
    <>
      <Navbar {...nav} />
      <main>{children}</main>
    </>
  );
}
