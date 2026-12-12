import { config } from "@fortawesome/fontawesome-svg-core";
import {
  faAnglesLeft,
  faAnglesRight,
  faArrowRightFromBracket,
  faArrowRightToBracket,
  faBars,
  faCubes,
  faList,
  faTriangleExclamation,
  faUser,
} from "@fortawesome/free-solid-svg-icons";
import "@fortawesome/fontawesome-svg-core/styles.css";

config.autoAddCss = false;

export const icons = {
  collapse: faAnglesLeft,
  expand: faAnglesRight,
  homeProject: faCubes,
  logIn: faArrowRightToBracket,
  logOut: faArrowRightFromBracket,
  places: faBars,
  projects: faList,
  user: faUser,
  warning: faTriangleExclamation,
};
