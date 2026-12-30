type Props = {
  title: string;
  detail?: string;
};

export function ComingSoon({ title, detail }: Props) {
  return (
    <div className="coming-soon-panel">
      <h2>{title}</h2>
      <p>{detail ?? "Not available yet."}</p>
    </div>
  );
}
