import { cn } from "@/utils/helpers";
import netbranchFull from "@/assets/netbranch-full.svg";
import netbranchMark from "@/assets/netbranch.svg";

type Props = {
  size?: "small" | "default" | "large";
  mobile?: boolean;
};

const sizes = {
  small: {
    desktop: 14,
    mobile: 20,
  },
  default: {
    desktop: 22,
    mobile: 30,
  },
  large: {
    desktop: 24,
    mobile: 40,
  },
};

export const NetBranchLogo = ({ size = "default", mobile = true }: Props) => {
  return (
    <>
      <img
        src={netbranchFull}
        height={sizes[size].desktop}
        style={{ height: sizes[size].desktop }}
        alt="NetBranch Logo"
        className={cn(mobile && "hidden md:block", "group-hover:opacity-80 transition-all")}
      />
      {mobile && (
        <img
          src={netbranchMark}
          width={sizes[size].mobile}
          style={{ width: sizes[size].mobile }}
          alt="NetBranch Logo"
          className={cn(mobile && "md:hidden ml-4")}
        />
      )}
    </>
  );
};
